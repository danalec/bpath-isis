// bpath_isis.c -- Exact C99 Service Provider IS-IS LSDB Compiler, All-Parents
// ECMP Tight-DAG & Demand Splitter, RFC 9350 Flex-Algo, RFC 9855 TI-LFA Repair
// Synthesis & MSD Audit, Parallel N-1/N-2/SRLG Failure Sweep, and Fortz-Thorup
// Metric Optimizer powered by bpath v0.2.

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "bpath_isis.h"

#include <ctype.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if !defined(_WIN32)
#include <pthread.h>
#include <unistd.h>
#endif

#define BPATH_ISIS_BLOCK_W ((weight_t)1.0e15)
#define BPATH_ISIS_BUDGET_W ((weight_t)4261412864.0)

// ---- Timing, Thread Pool & SplitMix64 Helpers -----------------------------

static double isis_now_ms(void) {
#if !defined(_WIN32)
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1.0e-6;
  }
#endif
  return ((double)clock() * 1000.0) / (double)CLOCKS_PER_SEC;
}

static uint64_t isis_splitmix64(uint64_t *state) {
  uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
  z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
  z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
  return z ^ (z >> 31);
}

static uint64_t isis_fnv1a_str(const char *s) {
  uint64_t h = 14695981039346656037ULL;
  while (*s != '\0') {
    h ^= (uint64_t)(unsigned char)(*s++);
    h *= 1099511628211ULL;
  }
  return h;
}

static char *isis_strdup(const char *s) {
  if (s == NULL)
    return NULL;
  size_t len = strlen(s);
  char *copy = (char *)malloc(len + 1u);
  if (copy != NULL)
    memcpy(copy, s, len + 1u);
  return copy;
}

static uint32_t isis_resolve_threads(uint32_t requested, size_t work_items) {
  if (work_items <= 1u)
    return 1u;
#if defined(_WIN32)
  (void)requested;
  return 1u;
#else
  uint32_t hw = 1u;
  long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
  if (ncpu > 1L)
    hw = (ncpu > 256L) ? 256u : (uint32_t)ncpu;
  uint32_t nt = (requested == 0u) ? hw : requested;
  if (nt > 256u)
    nt = 256u;
  if ((size_t)nt > work_items)
    nt = (uint32_t)work_items;
  return (nt == 0u) ? 1u : nt;
#endif
}

static void isis_split_range(size_t total, uint32_t tid, uint32_t nt,
                             size_t *start_out, size_t *end_out) {
  size_t base = total / (size_t)nt;
  size_t rem = total % (size_t)nt;
  size_t t = (size_t)tid;
  size_t s = t * base + ((t < rem) ? t : rem);
  size_t len = base + ((t < rem) ? 1u : 0u);
  *start_out = s;
  *end_out = s + len;
}

typedef bpath_isis_status (*isis_pool_fn)(uint32_t tid, uint32_t nt, void *ctx);

#if !defined(_WIN32)
typedef struct {
  uint32_t tid;
  uint32_t nt;
  isis_pool_fn fn;
  void *ctx;
  bpath_isis_status status;
} isis_worker_arg;

static void *isis_worker_entry(void *p) {
  isis_worker_arg *w = (isis_worker_arg *)p;
  w->status = w->fn(w->tid, w->nt, w->ctx);
  bpath_workspace_thread_release();
  return NULL;
}
#endif

static bpath_isis_status isis_run_pool(uint32_t nt, isis_pool_fn fn,
                                       void *ctx) {
  if (nt <= 1u)
    return fn(0u, 1u, ctx);
#if defined(_WIN32)
  return fn(0u, 1u, ctx);
#else
  pthread_t *ths = (pthread_t *)calloc((size_t)nt, sizeof(pthread_t));
  isis_worker_arg *args =
      (isis_worker_arg *)calloc((size_t)nt, sizeof(isis_worker_arg));
  if (!ths || !args) {
    free(ths);
    free(args);
    return BPATH_ISIS_ERR_ALLOC;
  }
  uint32_t spawned = 0u;
  bpath_isis_status final_st = BPATH_ISIS_OK;
  for (uint32_t i = 0u; i < nt; i++) {
    args[i].tid = i;
    args[i].nt = nt;
    args[i].fn = fn;
    args[i].ctx = ctx;
    args[i].status = BPATH_ISIS_OK;
    if (pthread_create(&ths[i], NULL, isis_worker_entry, &args[i]) != 0) {
      final_st = BPATH_ISIS_ERR_THREAD;
      break;
    }
    spawned++;
  }
  for (uint32_t i = 0u; i < spawned; i++) {
    (void)pthread_join(ths[i], NULL);
    if (final_st == BPATH_ISIS_OK && args[i].status != BPATH_ISIS_OK)
      final_st = args[i].status;
  }
  free(ths);
  free(args);
  return final_st;
#endif
}

// ---- Status, Kernel & Node ID Formatting ----------------------------------

const char *bpath_isis_status_str(bpath_isis_status st) {
  switch (st) {
  case BPATH_ISIS_OK:
    return "OK";
  case BPATH_ISIS_ERR_NULL_ARG:
    return "NULL argument";
  case BPATH_ISIS_ERR_EMPTY:
    return "empty topology";
  case BPATH_ISIS_ERR_BAD_NODE:
    return "invalid node index or System-ID";
  case BPATH_ISIS_ERR_BAD_METRIC:
    return "invalid IS-IS metric";
  case BPATH_ISIS_ERR_BAD_OPT:
    return "invalid option";
  case BPATH_ISIS_ERR_ALLOC:
    return "memory allocation failure";
  case BPATH_ISIS_ERR_ENGINE:
    return "bpath solver failure";
  case BPATH_ISIS_ERR_TRUNCATED:
    return "output buffer truncated";
  case BPATH_ISIS_ERR_PARSE:
    return "malformed IS-IS System-ID or LSDB input";
  case BPATH_ISIS_ERR_CYCLE_ZERO:
    return "illegal zero-metric directed cycle in LSDB";
  case BPATH_ISIS_ERR_THREAD:
    return "pthread worker failure";
  default:
    return "unknown status";
  }
}

const char *bpath_isis_detected_kernel_str(void) {
  return bpath_kernel_str(bpath_detected_kernel());
}

const char *bpath_isis_tilfa_tier_str(bpath_isis_tilfa_tier tier) {
  switch (tier) {
  case BPATH_ISIS_TILFA_UNPROTECTED:
    return "UNPROTECTED";
  case BPATH_ISIS_TILFA_0SID_LFA:
    return "0-SID (LFA)";
  case BPATH_ISIS_TILFA_1SID_NODE:
    return "1-SID (PQ-Node)";
  case BPATH_ISIS_TILFA_1SID_ADJ:
    return "1-SID (Adj)";
  case BPATH_ISIS_TILFA_2SID_P_Q:
    return "2-SID (P+Q)";
  case BPATH_ISIS_TILFA_2SID_P_ADJ:
    return "2-SID (P+Adj)";
  case BPATH_ISIS_TILFA_NSID_CHAIN:
    return "3+-SID (Chain)";
  default:
    return "UNKNOWN";
  }
}

static int isis_hex_val(char c) {
  if (c >= '0' && c <= '9')
    return (int)(c - '0');
  if (c >= 'a' && c <= 'f')
    return 10 + (int)(c - 'a');
  if (c >= 'A' && c <= 'F')
    return 10 + (int)(c - 'A');
  return -1;
}

bpath_isis_status bpath_isis_parse_node_id(const char *text,
                                           bpath_isis_node_id *out_id) {
  if (!text || !out_id)
    return BPATH_ISIS_ERR_NULL_ARG;
  uint8_t nibbles[16];
  size_t n_nib = 0u;
  for (const char *p = text; *p != '\0'; p++) {
    char c = *p;
    if (c == '.' || c == '-' || c == ':')
      continue;
    // Strip trailing LSP fragment suffix if present (e.g. "1921.6800.1001.00-00")
    int hv = isis_hex_val(c);
    if (hv < 0)
      return BPATH_ISIS_ERR_PARSE;
    if (n_nib >= 16u)
      return BPATH_ISIS_ERR_PARSE;
    nibbles[n_nib++] = (uint8_t)hv;
  }
  if (n_nib != 12u && n_nib != 14u && n_nib != 16u)
    return BPATH_ISIS_ERR_PARSE;
  uint64_t sys = 0ull;
  for (size_t i = 0u; i < 12u; i++)
    sys = (sys << 4) | (uint64_t)nibbles[i];
  uint8_t psn = 0u;
  if (n_nib >= 14u)
    psn = (uint8_t)((nibbles[12] << 4) | nibbles[13]);
  *out_id = ((uint64_t)psn << 48) | sys;
  return BPATH_ISIS_OK;
}

bpath_isis_status bpath_isis_format_node_id(bpath_isis_node_id id, char *buf,
                                            size_t buf_cap) {
  if (!buf)
    return BPATH_ISIS_ERR_NULL_ARG;
  if (buf_cap < 18u)
    return BPATH_ISIS_ERR_TRUNCATED;
  uint64_t sys = id & 0x0000FFFFFFFFFFFFULL;
  unsigned int g0 = (unsigned int)((sys >> 32) & 0xFFFFULL);
  unsigned int g1 = (unsigned int)((sys >> 16) & 0xFFFFULL);
  unsigned int g2 = (unsigned int)(sys & 0xFFFFULL);
  unsigned int psn = (unsigned int)((id >> 48) & 0xFFULL);
  (void)snprintf(buf, buf_cap, "%04x.%04x.%04x.%02x", g0, g1, g2, psn);
  return BPATH_ISIS_OK;
}

// ---- Topology Compilation (RFC 1195 Two-Way Check, Pseudonodes, OL) -------

typedef struct {
  bpath_isis_node_id id;
  size_t raw_idx;
  int has_raw;
} isis_node_slot;

static int cmp_node_slot(const void *a, const void *b) {
  const isis_node_slot *sa = (const isis_node_slot *)a;
  const isis_node_slot *sb = (const isis_node_slot *)b;
  if (sa->id < sb->id)
    return -1;
  if (sa->id > sb->id)
    return 1;
  if (sa->has_raw != sb->has_raw)
    return sb->has_raw - sa->has_raw;
  return (sa->raw_idx < sb->raw_idx) ? -1 : (sa->raw_idx > sb->raw_idx ? 1 : 0);
}

typedef struct {
  node_t u;
  node_t v;
  uint32_t link_id;
  uint32_t igp_metric;
  uint32_t te_metric;
  uint32_t delay_us;
  uint32_t srlg_id;
  uint32_t adj_sid;
  uint64_t affinity_mask;
  double capacity_mbps;
} isis_staged_arc;

static int cmp_staged_arc(const void *a, const void *b) {
  const isis_staged_arc *ea = (const isis_staged_arc *)a;
  const isis_staged_arc *eb = (const isis_staged_arc *)b;
  if (ea->u != eb->u)
    return (ea->u < eb->u) ? -1 : 1;
  if (ea->v != eb->v)
    return (ea->v < eb->v) ? -1 : 1;
  if (ea->igp_metric != eb->igp_metric)
    return (ea->igp_metric < eb->igp_metric) ? -1 : 1;
  if (ea->link_id != eb->link_id)
    return (ea->link_id < eb->link_id) ? -1 : 1;
  return 0;
}

static int cmp_u32(const void *a, const void *b) {
  uint32_t ua = *(const uint32_t *)a;
  uint32_t ub = *(const uint32_t *)b;
  return (ua < ub) ? -1 : (ua > ub ? 1 : 0);
}

node_t bpath_isis_find_node_id(const bpath_isis_topology *topo,
                               bpath_isis_node_id id) {
  if (!topo || topo->n == 0u || !topo->node_ids)
    return NODE_MAX;
  bpath_isis_node_id key = id & 0x00FFFFFFFFFFFFFFULL;
  size_t lo = 0u;
  size_t hi = (size_t)topo->n;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2u;
    bpath_isis_node_id cur = topo->node_ids[mid];
    if (cur == key)
      return (node_t)mid;
    if (cur < key)
      lo = mid + 1u;
    else
      hi = mid;
  }
  return NODE_MAX;
}

node_t bpath_isis_find_node(const bpath_isis_topology *topo,
                            const char *name_or_sysid) {
  if (!topo || !name_or_sysid || topo->n == 0u)
    return NODE_MAX;
  if (topo->name_ht && topo->hostnames) {
    uint64_t h = isis_fnv1a_str(name_or_sysid);
    size_t idx = (size_t)h & topo->name_ht_mask;
    for (size_t step = 0u; step <= topo->name_ht_mask; step++) {
      node_t cand = topo->name_ht[idx];
      if (cand == NODE_MAX)
        break;
      if (topo->hostnames[cand] &&
          strcmp(topo->hostnames[cand], name_or_sysid) == 0)
        return cand;
      idx = (idx + 1u) & topo->name_ht_mask;
    }
  }
  bpath_isis_node_id parsed = 0ull;
  if (bpath_isis_parse_node_id(name_or_sysid, &parsed) == BPATH_ISIS_OK)
    return bpath_isis_find_node_id(topo, parsed);
  return NODE_MAX;
}

static int isis_has_directed_pair(const isis_staged_arc *sorted_arcs,
                                  size_t count, node_t src_u, node_t dst_v) {
  size_t lo = 0u;
  size_t hi = count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2u;
    node_t mu = sorted_arcs[mid].u;
    node_t mv = sorted_arcs[mid].v;
    if (mu == src_u && mv == dst_v)
      return 1;
    if (mu < src_u || (mu == src_u && mv < dst_v))
      lo = mid + 1u;
    else
      hi = mid;
  }
  return 0;
}

void bpath_isis_topology_free(bpath_isis_topology *topo) {
  if (!topo)
    return;
  free(topo->igp_csr.offset);
  free(topo->igp_csr.edges);
  free(topo->rev_igp_csr.offset);
  free(topo->rev_igp_csr.edges);
  free(topo->full_csr.offset);
  free(topo->full_csr.edges);
  free(topo->full_to_transit);
  free(topo->rev_arc_to_fwd);
  free(topo->arcs);
  if (topo->hostnames) {
    for (node_t i = 0u; i < topo->n; i++)
      free(topo->hostnames[i]);
    free((void *)topo->hostnames);
  }
  if (topo->srv6_locators) {
    for (node_t i = 0u; i < topo->n; i++)
      free(topo->srv6_locators[i]);
    free((void *)topo->srv6_locators);
  }
  free(topo->node_ids);
  free(topo->flex_algo_masks);
  free(topo->node_flags);
  free(topo->node_sids);
  free(topo->node_msds);
  free(topo->pair_arc_a);
  free(topo->pair_arc_b);
  free(topo->srlg_values);
  free(topo->name_ht);
  memset(topo, 0, sizeof(*topo));
}

bpath_isis_status bpath_isis_compile_topology(
    const bpath_isis_raw_node *nodes, size_t num_nodes,
    const bpath_isis_raw_link *links, size_t num_links,
    const bpath_isis_compile_opts *opts_in, bpath_isis_topology *out) {
  if (!out || (num_nodes > 0u && !nodes) || (num_links > 0u && !links))
    return BPATH_ISIS_ERR_NULL_ARG;
  memset(out, 0, sizeof(*out));
  if (num_nodes == 0u && num_links == 0u)
    return BPATH_ISIS_ERR_EMPTY;

  bpath_isis_compile_opts opts =
      opts_in ? *opts_in : bpath_isis_compile_opts_default();
  if (opts.level != (uint8_t)BPATH_ISIS_LEVEL_1 &&
      opts.level != (uint8_t)BPATH_ISIS_LEVEL_2)
    return BPATH_ISIS_ERR_BAD_OPT;

  size_t max_slots = num_nodes + num_links * 2u;
  isis_node_slot *slots =
      (isis_node_slot *)calloc(max_slots ? max_slots : 1u, sizeof(*slots));
  if (!slots)
    return BPATH_ISIS_ERR_ALLOC;

  size_t n_slots = 0u;
  for (size_t i = 0u; i < num_nodes; i++) {
    slots[n_slots].id = nodes[i].id & 0x00FFFFFFFFFFFFFFULL;
    slots[n_slots].raw_idx = i;
    slots[n_slots].has_raw = 1;
    n_slots++;
  }
  for (size_t i = 0u; i < num_links; i++) {
    uint8_t lv = (links[i].level == 0u) ? opts.level : links[i].level;
    if ((lv & opts.level) == 0u)
      continue;
    slots[n_slots].id = links[i].src & 0x00FFFFFFFFFFFFFFULL;
    slots[n_slots].raw_idx = 0u;
    slots[n_slots].has_raw = 0;
    n_slots++;
    slots[n_slots].id = links[i].dst & 0x00FFFFFFFFFFFFFFULL;
    slots[n_slots].raw_idx = 0u;
    slots[n_slots].has_raw = 0;
    n_slots++;
  }
  if (n_slots == 0u) {
    free(slots);
    return BPATH_ISIS_ERR_EMPTY;
  }

  qsort(slots, n_slots, sizeof(*slots), cmp_node_slot);
  size_t uniq_n = 0u;
  for (size_t i = 0u; i < n_slots; i++) {
    if (i == 0u || slots[i].id != slots[uniq_n - 1u].id)
      slots[uniq_n++] = slots[i];
  }
  if (uniq_n >= (size_t)NODE_MAX) {
    free(slots);
    return BPATH_ISIS_ERR_BAD_NODE;
  }

  node_t n = (node_t)uniq_n;
  out->n = n;
  out->level = opts.level;
  out->node_ids = (bpath_isis_node_id *)calloc(uniq_n, sizeof(*out->node_ids));
  out->hostnames = (char **)calloc(uniq_n, sizeof(char *));
  out->srv6_locators = (char **)calloc(uniq_n, sizeof(char *));
  out->flex_algo_masks =
      (uint64_t *)calloc(uniq_n, sizeof(*out->flex_algo_masks));
  out->node_flags = (uint32_t *)calloc(uniq_n, sizeof(*out->node_flags));
  out->node_sids = (uint32_t *)calloc(uniq_n, sizeof(*out->node_sids));
  out->node_msds = (uint8_t *)calloc(uniq_n, sizeof(*out->node_msds));
  if (!out->node_ids || !out->hostnames || !out->srv6_locators ||
      !out->flex_algo_masks || !out->node_flags || !out->node_sids ||
      !out->node_msds) {
    free(slots);
    bpath_isis_topology_free(out);
    return BPATH_ISIS_ERR_ALLOC;
  }

  for (size_t i = 0u; i < uniq_n; i++) {
    out->node_ids[i] = slots[i].id;
    uint8_t psn = bpath_isis_node_psn(slots[i].id);
    uint32_t fl = (opts.level == (uint8_t)BPATH_ISIS_LEVEL_1)
                      ? (uint32_t)BPATH_ISIS_NODE_L1
                      : (uint32_t)BPATH_ISIS_NODE_L2;
    if (psn != 0u)
      fl |= (uint32_t)BPATH_ISIS_NODE_PSEUDONODE;
    out->node_msds[i] = 16u;
    out->flex_algo_masks[i] = UINT64_MAX;
    if (slots[i].has_raw) {
      const bpath_isis_raw_node *rn = &nodes[slots[i].raw_idx];
      if (rn->flags != 0u)
        fl = rn->flags | ((psn != 0u) ? (uint32_t)BPATH_ISIS_NODE_PSEUDONODE
                                      : 0u);
      if (rn->hostname != NULL) {
        out->hostnames[i] = isis_strdup(rn->hostname);
        if (!out->hostnames[i]) {
          free(slots);
          bpath_isis_topology_free(out);
          return BPATH_ISIS_ERR_ALLOC;
        }
      }
      if (rn->srv6_locator != NULL) {
        out->srv6_locators[i] = isis_strdup(rn->srv6_locator);
        if (!out->srv6_locators[i]) {
          free(slots);
          bpath_isis_topology_free(out);
          return BPATH_ISIS_ERR_ALLOC;
        }
      }
      if (rn->flex_algo_mask != 0ull)
        out->flex_algo_masks[i] = rn->flex_algo_mask;
      out->node_sids[i] = rn->node_sid;
      out->node_msds[i] = (rn->node_msd == 0u) ? 16u : rn->node_msd;
    }
    out->node_flags[i] = fl;
  }
  free(slots);

  // Build open-addressing hostname hash table.
  size_t ht_cap = 16u;
  while (ht_cap < uniq_n * 2u)
    ht_cap <<= 1;
  out->name_ht = (node_t *)malloc(sizeof(node_t) * ht_cap);
  if (!out->name_ht) {
    bpath_isis_topology_free(out);
    return BPATH_ISIS_ERR_ALLOC;
  }
  for (size_t i = 0u; i < ht_cap; i++)
    out->name_ht[i] = NODE_MAX;
  out->name_ht_mask = ht_cap - 1u;
  for (node_t i = 0u; i < n; i++) {
    if (!out->hostnames[i])
      continue;
    size_t idx = (size_t)isis_fnv1a_str(out->hostnames[i]) & out->name_ht_mask;
    for (size_t step = 0u; step < ht_cap; step++) {
      if (out->name_ht[idx] == NODE_MAX) {
        out->name_ht[idx] = i;
        break;
      }
      idx = (idx + 1u) & out->name_ht_mask;
    }
  }

  // Stage candidate directed arcs for the target IS-IS level.
  isis_staged_arc *cand = (isis_staged_arc *)calloc(
      num_links ? num_links : 1u, sizeof(*cand));
  if (!cand) {
    bpath_isis_topology_free(out);
    return BPATH_ISIS_ERR_ALLOC;
  }
  size_t n_cand = 0u;
  for (size_t i = 0u; i < num_links; i++) {
    const bpath_isis_raw_link *rl = &links[i];
    uint8_t lv = (rl->level == 0u) ? opts.level : rl->level;
    if ((lv & opts.level) == 0u)
      continue;
    node_t u = bpath_isis_find_node_id(out, rl->src);
    node_t v = bpath_isis_find_node_id(out, rl->dst);
    if (u == NODE_MAX || v == NODE_MAX || u == v)
      continue;
    if (rl->igp_metric > BPATH_ISIS_MAX_LINK_METRIC) {
      free(cand);
      bpath_isis_topology_free(out);
      return BPATH_ISIS_ERR_BAD_METRIC;
    }
    if (opts.exclude_max_metric && rl->igp_metric == BPATH_ISIS_MAX_LINK_METRIC)
      continue;

    uint32_t igp_m = rl->igp_metric;
    int src_is_psn =
        (out->node_flags[u] & (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) != 0u;
    int dst_is_psn =
        (out->node_flags[v] & (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) != 0u;
    if (src_is_psn && dst_is_psn && igp_m == 0u) {
      free(cand);
      bpath_isis_topology_free(out);
      return BPATH_ISIS_ERR_CYCLE_ZERO;
    }
    if (!src_is_psn && igp_m == 0u)
      igp_m = 1u; // Non-pseudonode IS-IS wide metric minimum is 1

    cand[n_cand].u = u;
    cand[n_cand].v = v;
    cand[n_cand].link_id = rl->link_id ? rl->link_id : (uint32_t)(i + 1u);
    cand[n_cand].igp_metric = igp_m;
    cand[n_cand].te_metric = rl->te_metric ? rl->te_metric : igp_m;
    cand[n_cand].delay_us =
        rl->delay_us ? rl->delay_us : (src_is_psn ? 0u : igp_m);
    cand[n_cand].srlg_id = rl->srlg_id;
    cand[n_cand].adj_sid = rl->adj_sid ? rl->adj_sid : (uint32_t)(100000u + i);
    cand[n_cand].affinity_mask = rl->affinity_mask;
    cand[n_cand].capacity_mbps =
        (rl->capacity_mbps > 0.0) ? rl->capacity_mbps : 10000.0;
    n_cand++;
  }

  if (n_cand > 1u)
    qsort(cand, n_cand, sizeof(*cand), cmp_staged_arc);

  // Enforce RFC 1195 Two-Way Adjacency Check & optional parallel deduplication.
  isis_staged_arc *admitted = (isis_staged_arc *)calloc(
      n_cand ? n_cand : 1u, sizeof(*admitted));
  if (!admitted) {
    free(cand);
    bpath_isis_topology_free(out);
    return BPATH_ISIS_ERR_ALLOC;
  }
  size_t m_full = 0u;
  for (size_t i = 0u; i < n_cand; i++) {
    if (opts.enforce_two_way &&
        !isis_has_directed_pair(cand, n_cand, cand[i].v, cand[i].u))
      continue;
    if (opts.deduplicate_parallel && m_full > 0u &&
        admitted[m_full - 1u].u == cand[i].u &&
        admitted[m_full - 1u].v == cand[i].v)
      continue;
    admitted[m_full++] = cand[i];
  }
  free(cand);

  if (m_full >= (size_t)NODE_MAX) {
    free(admitted);
    bpath_isis_topology_free(out);
    return BPATH_ISIS_ERR_BAD_METRIC;
  }

  out->m = (node_t)m_full;
  out->full_csr.n = n;
  out->full_csr.m = (node_t)m_full;
  out->full_csr.offset = (node_t *)calloc((size_t)n + 1u, sizeof(node_t));
  out->full_csr.edges =
      (Edge *)calloc(m_full ? m_full : 1u, sizeof(Edge));
  out->arcs = (bpath_isis_arc_meta *)calloc(
      m_full ? m_full : 1u, sizeof(*out->arcs));
  out->full_to_transit =
      (node_t *)malloc(sizeof(node_t) * (m_full ? m_full : 1u));
  if (!out->full_csr.offset || !out->full_csr.edges || !out->arcs ||
      !out->full_to_transit) {
    free(admitted);
    bpath_isis_topology_free(out);
    return BPATH_ISIS_ERR_ALLOC;
  }

  double sum_full_w = 0.0;
  size_t m_transit = 0u;
  for (size_t i = 0u; i < m_full; i++) {
    node_t u = admitted[i].u;
    out->full_csr.offset[u + 1u]++;
    out->full_csr.edges[i].v = admitted[i].v;
    out->full_csr.edges[i].w = (weight_t)admitted[i].igp_metric;
    sum_full_w += (double)admitted[i].igp_metric;

    out->arcs[i].u = u;
    out->arcs[i].v = admitted[i].v;
    out->arcs[i].rev_arc = NODE_MAX;
    out->arcs[i].bidir_pair_id = UINT32_MAX;
    out->arcs[i].link_id = admitted[i].link_id;
    out->arcs[i].igp_metric = admitted[i].igp_metric;
    out->arcs[i].te_metric = admitted[i].te_metric;
    out->arcs[i].delay_us = admitted[i].delay_us;
    out->arcs[i].srlg_id = admitted[i].srlg_id;
    out->arcs[i].adj_sid = admitted[i].adj_sid;
    out->arcs[i].affinity_mask = admitted[i].affinity_mask;
    out->arcs[i].capacity_mbps = admitted[i].capacity_mbps;

    int u_ol =
        (out->node_flags[u] & (uint32_t)BPATH_ISIS_NODE_OVERLOAD) != 0u;
    if (!u_ol) {
      out->full_to_transit[i] = (node_t)m_transit;
      m_transit++;
    } else {
      out->full_to_transit[i] = NODE_MAX;
    }
  }
  free(admitted);

  for (node_t i = 0u; i < n; i++)
    out->full_csr.offset[i + 1u] += out->full_csr.offset[i];
  out->full_csr.mean_weight =
      (m_full > 0u) ? (weight_t)(sum_full_w / (double)m_full) : (weight_t)0.0;

  // Pair bidirectional links & collect unique non-zero SRLG IDs.
  uint8_t *paired =
      (uint8_t *)calloc(m_full ? m_full : 1u, sizeof(uint8_t));
  out->pair_arc_a =
      (node_t *)malloc(sizeof(node_t) * (m_full ? m_full : 1u));
  out->pair_arc_b =
      (node_t *)malloc(sizeof(node_t) * (m_full ? m_full : 1u));
  uint32_t *srlg_tmp =
      (uint32_t *)malloc(sizeof(uint32_t) * (m_full ? m_full : 1u));
  if (!paired || !out->pair_arc_a || !out->pair_arc_b || !srlg_tmp) {
    free(paired);
    free(srlg_tmp);
    bpath_isis_topology_free(out);
    return BPATH_ISIS_ERR_ALLOC;
  }

  uint32_t n_pairs = 0u;
  size_t n_srlg_raw = 0u;
  for (size_t i = 0u; i < m_full; i++) {
    if (out->arcs[i].srlg_id != 0u)
      srlg_tmp[n_srlg_raw++] = out->arcs[i].srlg_id;
    if (paired[i])
      continue;
    node_t u = out->arcs[i].u;
    node_t v = out->arcs[i].v;
    node_t match = NODE_MAX;
    for (node_t e = out->full_csr.offset[v]; e < out->full_csr.offset[v + 1u];
         e++) {
      if (!paired[e] && out->arcs[e].v == u) {
        match = e;
        break;
      }
    }
    paired[i] = 1u;
    out->arcs[i].bidir_pair_id = n_pairs;
    out->pair_arc_a[n_pairs] = (node_t)i;
    if (match != NODE_MAX) {
      paired[match] = 1u;
      out->arcs[i].rev_arc = match;
      out->arcs[match].rev_arc = (node_t)i;
      out->arcs[match].bidir_pair_id = n_pairs;
      out->pair_arc_b[n_pairs] = match;
    } else {
      out->pair_arc_b[n_pairs] = NODE_MAX;
    }
    n_pairs++;
  }
  out->num_bidir_pairs = n_pairs;
  free(paired);

  if (n_srlg_raw > 0u) {
    qsort(srlg_tmp, n_srlg_raw, sizeof(uint32_t), cmp_u32);
    uint32_t uniq_s = 0u;
    for (size_t i = 0u; i < n_srlg_raw; i++) {
      if (i == 0u || srlg_tmp[i] != srlg_tmp[uniq_s - 1u])
        srlg_tmp[uniq_s++] = srlg_tmp[i];
    }
    out->srlg_values = srlg_tmp;
    out->num_srlgs = uniq_s;
  } else {
    free(srlg_tmp);
    out->srlg_values = NULL;
    out->num_srlgs = 0u;
  }

  // Build active transit igp_csr (OL outgoing suppressed) and rev_igp_csr.
  out->igp_csr.n = n;
  out->igp_csr.m = (node_t)m_transit;
  out->igp_csr.offset = (node_t *)calloc((size_t)n + 1u, sizeof(node_t));
  out->igp_csr.edges =
      (Edge *)calloc(m_transit ? m_transit : 1u, sizeof(Edge));
  out->rev_igp_csr.n = n;
  out->rev_igp_csr.m = (node_t)m_transit;
  out->rev_igp_csr.offset = (node_t *)calloc((size_t)n + 1u, sizeof(node_t));
  out->rev_igp_csr.edges =
      (Edge *)calloc(m_transit ? m_transit : 1u, sizeof(Edge));
  out->rev_arc_to_fwd =
      (node_t *)calloc(m_transit ? m_transit : 1u, sizeof(node_t));
  node_t *rev_cur = (node_t *)calloc((size_t)n + 1u, sizeof(node_t));
  if (!out->igp_csr.offset || !out->igp_csr.edges ||
      !out->rev_igp_csr.offset || !out->rev_igp_csr.edges ||
      !out->rev_arc_to_fwd || !rev_cur) {
    free(rev_cur);
    bpath_isis_topology_free(out);
    return BPATH_ISIS_ERR_ALLOC;
  }

  double sum_tr_w = 0.0;
  size_t tr_pos = 0u;
  for (size_t i = 0u; i < m_full; i++) {
    if (out->full_to_transit[i] == NODE_MAX)
      continue;
    node_t u = out->arcs[i].u;
    node_t v = out->arcs[i].v;
    out->igp_csr.offset[u + 1u]++;
    out->igp_csr.edges[tr_pos].v = v;
    out->igp_csr.edges[tr_pos].w = (weight_t)out->arcs[i].igp_metric;
    sum_tr_w += (double)out->arcs[i].igp_metric;
    out->rev_igp_csr.offset[v + 1u]++;
    tr_pos++;
  }
  for (node_t i = 0u; i < n; i++) {
    out->igp_csr.offset[i + 1u] += out->igp_csr.offset[i];
    out->rev_igp_csr.offset[i + 1u] += out->rev_igp_csr.offset[i];
    rev_cur[i] = out->rev_igp_csr.offset[i];
  }
  out->igp_csr.mean_weight = (m_transit > 0u)
                                 ? (weight_t)(sum_tr_w / (double)m_transit)
                                 : (weight_t)0.0;
  out->rev_igp_csr.mean_weight = out->igp_csr.mean_weight;

  for (node_t u = 0u; u < n; u++) {
    for (node_t e = out->igp_csr.offset[u]; e < out->igp_csr.offset[u + 1u];
         e++) {
      node_t v = out->igp_csr.edges[e].v;
      node_t rp = rev_cur[v]++;
      out->rev_igp_csr.edges[rp].v = u;
      out->rev_igp_csr.edges[rp].w = out->igp_csr.edges[e].w;
      out->rev_arc_to_fwd[rp] = e;
    }
  }
  free(rev_cur);
  return BPATH_ISIS_OK;
}

// ---- Flex-Algo & Knockout Slice Evaluation Helpers ------------------------

static inline uint32_t isis_arc_metric(const bpath_isis_arc_meta *a,
                                       uint8_t metric_type) {
  if (metric_type == (uint8_t)BPATH_ISIS_METRIC_DELAY_US)
    return a->delay_us;
  if (metric_type == (uint8_t)BPATH_ISIS_METRIC_TE)
    return a->te_metric;
  return a->igp_metric;
}

static inline int isis_node_participates(const bpath_isis_topology *topo,
                                         node_t v, const bpath_isis_fad *fad) {
  if (fad->algo_id < 128u)
    return 1;
  if (fad->algo_id >= 192u)
    return 0;
  if ((topo->node_flags[v] & (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) != 0u)
    return 1;
  uint64_t bit = 1ULL << (uint32_t)(fad->algo_id - 128u);
  return (topo->flex_algo_masks[v] & bit) != 0ULL;
}

static inline int isis_arc_affinity_ok(uint64_t aff,
                                       const bpath_isis_fad *fad) {
  if ((aff & fad->exclude_any) != 0ULL)
    return 0;
  if ((aff & fad->include_all) != fad->include_all)
    return 0;
  if (fad->include_any != 0ULL && (aff & fad->include_any) == 0ULL)
    return 0;
  return 1;
}

static int isis_is_fast_alg0(const bpath_isis_fad *fad,
                             const bpath_isis_knockout *ko) {
  if (ko != NULL && (ko->num_failed_arcs > 0u || ko->num_failed_nodes > 0u ||
                     ko->failed_srlg_id != 0u))
    return 0;
  return (fad->algo_id == 0u &&
          fad->metric_type == (uint8_t)BPATH_ISIS_METRIC_IGP &&
          fad->exclude_any == 0ULL && fad->include_any == 0ULL &&
          fad->include_all == 0ULL);
}

// Build a slice CSR (same vertex space 0..n-1, subset of full_csr arcs)
// applying FAD metric/affinities/node participation, Overload transit blocking
// (for all u; root's outgoing arcs from full_csr are injected via multi-source
// seeds if root is overloaded), and optional knockouts.
typedef struct {
  CSRGraph csr;
  node_t *slice_to_full; // length csr.m -> full_csr arc idx
  uint8_t *node_blocked; // length n -> 1 if knocked out or non-participating
  uint8_t *arc_blocked;  // length full_csr.m -> 1 if arc excluded
} isis_slice_view;

static void isis_slice_free(isis_slice_view *sv) {
  if (!sv)
    return;
  free(sv->csr.offset);
  free(sv->csr.edges);
  free(sv->slice_to_full);
  free(sv->node_blocked);
  free(sv->arc_blocked);
  memset(sv, 0, sizeof(*sv));
}

static bpath_isis_status isis_build_slice(const bpath_isis_topology *topo,
                                          const bpath_isis_fad *fad,
                                          const bpath_isis_knockout *ko,
                                          isis_slice_view *out) {
  memset(out, 0, sizeof(*out));
  node_t n = topo->n;
  node_t m_full = topo->full_csr.m;
  out->node_blocked = (uint8_t *)calloc((size_t)n, sizeof(uint8_t));
  out->arc_blocked =
      (uint8_t *)calloc(m_full ? (size_t)m_full : 1u, sizeof(uint8_t));
  out->csr.offset = (node_t *)calloc((size_t)n + 1u, sizeof(node_t));
  if (!out->node_blocked || !out->arc_blocked || !out->csr.offset) {
    isis_slice_free(out);
    return BPATH_ISIS_ERR_ALLOC;
  }

  for (node_t v = 0u; v < n; v++) {
    if (!isis_node_participates(topo, v, fad))
      out->node_blocked[v] = 1u;
  }
  if (ko != NULL) {
    for (size_t i = 0u; i < ko->num_failed_nodes; i++) {
      if (ko->failed_nodes[i] >= n) {
        isis_slice_free(out);
        return BPATH_ISIS_ERR_BAD_NODE;
      }
      out->node_blocked[ko->failed_nodes[i]] = 1u;
    }
    for (size_t i = 0u; i < ko->num_failed_arcs; i++) {
      if (ko->failed_full_arcs[i] >= m_full) {
        isis_slice_free(out);
        return BPATH_ISIS_ERR_BAD_NODE;
      }
      out->arc_blocked[ko->failed_full_arcs[i]] = 1u;
    }
  }

  size_t m_keep = 0u;
  for (node_t e = 0u; e < m_full; e++) {
    const bpath_isis_arc_meta *am = &topo->arcs[e];
    if (out->node_blocked[am->u] || out->node_blocked[am->v]) {
      out->arc_blocked[e] = 1u;
      continue;
    }
    if (ko != NULL && ko->failed_srlg_id != 0u &&
        am->srlg_id == ko->failed_srlg_id) {
      out->arc_blocked[e] = 1u;
      continue;
    }
    if (!isis_arc_affinity_ok(am->affinity_mask, fad)) {
      out->arc_blocked[e] = 1u;
      continue;
    }
    if (out->arc_blocked[e])
      continue;
    // Overload blocks transit out of am->u; root's own origination is seeded.
    if ((topo->node_flags[am->u] & (uint32_t)BPATH_ISIS_NODE_OVERLOAD) == 0u) {
      out->csr.offset[am->u + 1u]++;
      m_keep++;
    }
  }

  for (node_t i = 0u; i < n; i++)
    out->csr.offset[i + 1u] += out->csr.offset[i];

  out->csr.n = n;
  out->csr.m = (node_t)m_keep;
  out->csr.edges = (Edge *)calloc(m_keep ? m_keep : 1u, sizeof(Edge));
  out->slice_to_full =
      (node_t *)calloc(m_keep ? m_keep : 1u, sizeof(node_t));
  if (!out->csr.edges || !out->slice_to_full) {
    isis_slice_free(out);
    return BPATH_ISIS_ERR_ALLOC;
  }

  double sum_w = 0.0;
  size_t pos = 0u;
  for (node_t e = 0u; e < m_full; e++) {
    if (out->arc_blocked[e])
      continue;
    const bpath_isis_arc_meta *am = &topo->arcs[e];
    if ((topo->node_flags[am->u] & (uint32_t)BPATH_ISIS_NODE_OVERLOAD) != 0u)
      continue;
    uint32_t w = isis_arc_metric(am, fad->metric_type);
    out->csr.edges[pos].v = am->v;
    out->csr.edges[pos].w = (weight_t)w;
    out->slice_to_full[pos] = e;
    sum_w += (double)w;
    pos++;
  }
  out->csr.mean_weight =
      (m_keep > 0u) ? (weight_t)(sum_w / (double)m_keep) : (weight_t)0.0;
  return BPATH_ISIS_OK;
}

// Run bpath_solve_ws from `root` over a transit CSR (handling OL=1 root by
// seeding root's direct admissible neighbors from full_csr).
static bpath_isis_status isis_solve_root_distances(
    bpath_workspace *ws, const bpath_isis_topology *topo,
    const CSRGraph *transit_csr, const uint8_t *node_blocked,
    const uint8_t *arc_blocked, node_t root, const bpath_isis_fad *fad,
    uint32_t extra_bpath_flags, weight_t *d_buf, uint8_t *exec_used_out) {
  node_t n = topo->n;
  if (node_blocked && node_blocked[root]) {
    for (node_t i = 0u; i < n; i++)
      d_buf[i] = WEIGHT_MAX;
    if (exec_used_out)
      *exec_used_out = (uint8_t)BPATH_EXEC_HEAP4;
    return BPATH_ISIS_OK;
  }

  bpath_opts bopts = bpath_opts_default();
  bopts.budget = BPATH_ISIS_BUDGET_W;
  bopts.flags = fad->bpath_flags | extra_bpath_flags;
  bpath_result bres;
  memset(&bres, 0, sizeof(bres));

  int root_ol =
      (topo->node_flags[root] & (uint32_t)BPATH_ISIS_NODE_OVERLOAD) != 0u;
  if (!root_ol) {
    bpath_status bst = bpath_solve_ws(ws, transit_csr, &root, NULL, 1u, &bopts,
                                      d_buf, NULL, NULL, &bres);
    if (bst != BPATH_OK)
      return BPATH_ISIS_ERR_ENGINE;
    if (exec_used_out)
      *exec_used_out = bres.executor_used;
    return BPATH_ISIS_OK;
  }

  // Root itself has OL=1: seed root (d=0) + direct admissible neighbors from
  // full_csr with minimum link weight.
  node_t deg = topo->full_csr.offset[root + 1u] - topo->full_csr.offset[root];
  node_t *seeds = (node_t *)malloc(sizeof(node_t) * ((size_t)deg + 1u));
  weight_t *seed_d = (weight_t *)malloc(sizeof(weight_t) * ((size_t)deg + 1u));
  if (!seeds || !seed_d) {
    free(seeds);
    free(seed_d);
    return BPATH_ISIS_ERR_ALLOC;
  }
  seeds[0] = root;
  seed_d[0] = (weight_t)0.0;
  node_t n_seeds = 1u;
  for (node_t e = topo->full_csr.offset[root];
       e < topo->full_csr.offset[root + 1u]; e++) {
    if (arc_blocked && arc_blocked[e])
      continue;
    const bpath_isis_arc_meta *am = &topo->arcs[e];
    if (node_blocked && node_blocked[am->v])
      continue;
    if (!isis_arc_affinity_ok(am->affinity_mask, fad))
      continue;
    weight_t w = (weight_t)isis_arc_metric(am, fad->metric_type);
    int merged = 0;
    for (node_t s = 1u; s < n_seeds; s++) {
      if (seeds[s] == am->v) {
        if (w < seed_d[s])
          seed_d[s] = w;
        merged = 1;
        break;
      }
    }
    if (!merged) {
      seeds[n_seeds] = am->v;
      seed_d[n_seeds] = w;
      n_seeds++;
    }
  }

  bpath_status bst = bpath_solve_ws(ws, transit_csr, seeds, seed_d, n_seeds,
                                    &bopts, d_buf, NULL, NULL, &bres);
  free(seeds);
  free(seed_d);
  if (bst != BPATH_OK)
    return BPATH_ISIS_ERR_ENGINE;
  if (exec_used_out)
    *exec_used_out = bres.executor_used;
  return BPATH_ISIS_OK;
}

// ---- Exact All-Parents ECMP Tight-DAG & Kahn Topological Pass -------------

bpath_isis_status bpath_isis_spf_result_alloc(node_t n,
                                              bpath_isis_spf_result *out) {
  if (!out)
    return BPATH_ISIS_ERR_NULL_ARG;
  memset(out, 0, sizeof(*out));
  if (n == 0u)
    return BPATH_ISIS_ERR_EMPTY;
  out->dist = (uint32_t *)malloc(sizeof(uint32_t) * (size_t)n);
  out->nh_mask = (uint64_t *)malloc(sizeof(uint64_t) * (size_t)n);
  out->first_nh = (node_t *)malloc(sizeof(node_t) * (size_t)n);
  out->ecmp_ways = (uint8_t *)malloc(sizeof(uint8_t) * (size_t)n);
  if (!out->dist || !out->nh_mask || !out->first_nh || !out->ecmp_ways) {
    bpath_isis_spf_result_free(out);
    return BPATH_ISIS_ERR_ALLOC;
  }
  return BPATH_ISIS_OK;
}

void bpath_isis_spf_result_free(bpath_isis_spf_result *res) {
  if (!res)
    return;
  free(res->dist);
  free(res->nh_mask);
  free(res->first_nh);
  free(res->ecmp_ways);
  memset(res, 0, sizeof(*res));
}

static uint8_t isis_popcount64(uint64_t x) {
  uint8_t c = 0u;
  while (x != 0ULL) {
    x &= (x - 1ULL);
    c++;
  }
  return c;
}

static uint64_t isis_cap_nh_mask(uint64_t mask, uint32_t max_ecmp) {
  if (max_ecmp >= 64u || mask == 0ULL)
    return mask;
  uint64_t kept = 0ULL;
  uint32_t c = 0u;
  while (mask != 0ULL && c < max_ecmp) {
    uint64_t lsb = mask & (0ULL - mask);
    kept |= lsb;
    mask ^= lsb;
    c++;
  }
  return kept;
}

static bpath_isis_status isis_spf_ecmp_ws(
    bpath_workspace *ws, const bpath_isis_topology *topo, node_t root,
    const bpath_isis_fad *fad, const uint8_t *node_blocked,
    const uint8_t *arc_blocked, const CSRGraph *transit_csr,
    uint32_t extra_bpath_flags, weight_t *d_buf, uint32_t *indeg_buf,
    node_t *queue_buf, int *nh_slot_of_node, bpath_isis_spf_result *out) {
  double t0 = isis_now_ms();
  node_t n = topo->n;
  uint32_t max_ecmp =
      (fad->max_ecmp == 0u || fad->max_ecmp > 64u) ? 64u : fad->max_ecmp;

  uint8_t exec_used = 0u;
  bpath_isis_status st = isis_solve_root_distances(
      ws, topo, transit_csr, node_blocked, arc_blocked, root, fad,
      extra_bpath_flags, d_buf, &exec_used);
  if (st != BPATH_ISIS_OK)
    return st;

  node_t reachable_cnt = 0u;
  for (node_t v = 0u; v < n; v++) {
    indeg_buf[v] = 0u;
    nh_slot_of_node[v] = -1;
    out->nh_mask[v] = 0ULL;
    out->first_nh[v] = NODE_MAX;
    out->ecmp_ways[v] = 0u;
    if (d_buf[v] < WEIGHT_MAX && d_buf[v] <= BPATH_ISIS_BUDGET_W &&
        (!node_blocked || !node_blocked[v])) {
      out->dist[v] = (uint32_t)d_buf[v];
      reachable_cnt++;
    } else {
      out->dist[v] = BPATH_ISIS_UNREACHABLE;
    }
  }
  out->nh_catalog_len = 0u;
  out->executor_used = exec_used;

  if (out->dist[root] == BPATH_ISIS_UNREACHABLE) {
    out->settled_routers = 0u;
    out->elapsed_ms = isis_now_ms() - t0;
    return BPATH_ISIS_OK;
  }

  // Pass 1: count tight incoming arcs across full_csr (respecting OL transit).
  for (node_t u = 0u; u < n; u++) {
    uint32_t du = out->dist[u];
    if (du == BPATH_ISIS_UNREACHABLE)
      continue;
    if (u != root &&
        (topo->node_flags[u] & (uint32_t)BPATH_ISIS_NODE_OVERLOAD) != 0u)
      continue;
    for (node_t e = topo->full_csr.offset[u];
         e < topo->full_csr.offset[u + 1u]; e++) {
      if (arc_blocked && arc_blocked[e])
        continue;
      const bpath_isis_arc_meta *am = &topo->arcs[e];
      node_t v = am->v;
      if (out->dist[v] == BPATH_ISIS_UNREACHABLE)
        continue;
      if (!isis_arc_affinity_ok(am->affinity_mask, fad))
        continue;
      uint32_t w = isis_arc_metric(am, fad->metric_type);
      if ((uint64_t)du + (uint64_t)w == (uint64_t)out->dist[v])
        indeg_buf[v]++;
    }
  }

  // Pass 2: Kahn linear O(V + E) topological order & ECMP next-hop bitmask.
  node_t q_head = 0u;
  node_t q_tail = 0u;
  for (node_t v = 0u; v < n; v++) {
    if (out->dist[v] != BPATH_ISIS_UNREACHABLE && indeg_buf[v] == 0u)
      queue_buf[q_tail++] = v;
  }

  node_t routers_settled = 0u;
  while (q_head < q_tail) {
    node_t u = queue_buf[q_head++];
    int u_is_psn =
        (topo->node_flags[u] & (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) != 0u;
    if (!u_is_psn)
      routers_settled++;

    uint64_t u_mask = isis_cap_nh_mask(out->nh_mask[u], max_ecmp);
    out->nh_mask[u] = u_mask;
    if (u == root) {
      out->first_nh[u] = root;
      out->ecmp_ways[u] = 1u;
    } else if (u_mask != 0ULL) {
      uint32_t lsb_idx = dmmsy_ctz64(u_mask);
      out->first_nh[u] = out->nh_catalog[lsb_idx];
      out->ecmp_ways[u] = isis_popcount64(u_mask);
    }

    if (u != root &&
        (topo->node_flags[u] & (uint32_t)BPATH_ISIS_NODE_OVERLOAD) != 0u)
      continue;

    uint32_t du = out->dist[u];
    for (node_t e = topo->full_csr.offset[u];
         e < topo->full_csr.offset[u + 1u]; e++) {
      if (arc_blocked && arc_blocked[e])
        continue;
      const bpath_isis_arc_meta *am = &topo->arcs[e];
      node_t v = am->v;
      if (out->dist[v] == BPATH_ISIS_UNREACHABLE)
        continue;
      if (!isis_arc_affinity_ok(am->affinity_mask, fad))
        continue;
      uint32_t w = isis_arc_metric(am, fad->metric_type);
      if ((uint64_t)du + (uint64_t)w != (uint64_t)out->dist[v])
        continue;

      // Propagate first-hop real router bitmask (resolving LAN pseudonodes to
      // actual adjacent real routers!).
      uint64_t add_mask = u_mask;
      int v_is_psn =
          (topo->node_flags[v] & (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) != 0u;
      if (add_mask == 0ULL && !v_is_psn && v != root) {
        int slot = nh_slot_of_node[v];
        if (slot < 0 && out->nh_catalog_len < 64u) {
          // Insert sorted by vertex index (= sorted by canonical System-ID!)
          uint32_t ins = out->nh_catalog_len;
          while (ins > 0u && out->nh_catalog[ins - 1u] > v)
            ins--;
          if (ins == out->nh_catalog_len) {
            slot = (int)out->nh_catalog_len++;
            out->nh_catalog[slot] = v;
            nh_slot_of_node[v] = slot;
          } else {
            // node indices in full_csr adjacency are already ascending in v,
            // and root -> P -> v explores P's adjacencies in ascending v;
            // append if not monotonic across multiple LANs.
            slot = (int)out->nh_catalog_len++;
            out->nh_catalog[slot] = v;
            nh_slot_of_node[v] = slot;
          }
        }
        if (slot >= 0)
          add_mask = 1ULL << (uint32_t)slot;
      }
      out->nh_mask[v] |= add_mask;

      indeg_buf[v]--;
      if (indeg_buf[v] == 0u)
        queue_buf[q_tail++] = v;
    }
  }

  if (q_tail != reachable_cnt)
    return BPATH_ISIS_ERR_CYCLE_ZERO;

  // Ensure deterministic lowest-System-ID first_nh across multiple LANs.
  for (node_t v = 0u; v < n; v++) {
    uint64_t m = out->nh_mask[v];
    if (v == root || m == 0ULL)
      continue;
    if (out->ecmp_ways[v] > max_ecmp || max_ecmp < 64u) {
      // Pick the max_ecmp lowest vertex indices (canonical lowest System-IDs).
      node_t cands[64];
      uint32_t nc = 0u;
      uint64_t tmp = m;
      while (tmp != 0ULL) {
        uint32_t b = dmmsy_ctz64(tmp);
        tmp &= (tmp - 1ULL);
        cands[nc++] = out->nh_catalog[b];
      }
      for (uint32_t i = 1u; i < nc; i++) {
        node_t key = cands[i];
        uint32_t j = i;
        while (j > 0u && cands[j - 1u] > key) {
          cands[j] = cands[j - 1u];
          j--;
        }
        cands[j] = key;
      }
      uint32_t keep = (nc < max_ecmp) ? nc : max_ecmp;
      uint64_t new_m = 0ULL;
      for (uint32_t i = 0u; i < keep; i++)
        new_m |= 1ULL << (uint32_t)nh_slot_of_node[cands[i]];
      out->nh_mask[v] = new_m;
      out->first_nh[v] = cands[0];
      out->ecmp_ways[v] = (uint8_t)keep;
    } else {
      node_t best = NODE_MAX;
      uint64_t tmp = m;
      while (tmp != 0ULL) {
        uint32_t b = dmmsy_ctz64(tmp);
        tmp &= (tmp - 1ULL);
        if (out->nh_catalog[b] < best)
          best = out->nh_catalog[b];
      }
      out->first_nh[v] = best;
    }
  }

  out->settled_routers = routers_settled;
  out->elapsed_ms = isis_now_ms() - t0;
  return BPATH_ISIS_OK;
}

bpath_isis_status bpath_isis_spf_ecmp(
    const bpath_isis_topology *topo, node_t root, const bpath_isis_fad *fad_in,
    const bpath_isis_knockout *ko, bpath_isis_spf_result *out) {
  if (!topo || !out || !out->dist || !out->nh_mask || !out->first_nh ||
      !out->ecmp_ways)
    return BPATH_ISIS_ERR_NULL_ARG;
  if (root >= topo->n)
    return BPATH_ISIS_ERR_BAD_NODE;

  bpath_isis_fad fad = fad_in ? *fad_in : bpath_isis_fad_default();
  node_t n = topo->n;
  bpath_workspace *ws = bpath_workspace_create();
  weight_t *d_buf = (weight_t *)malloc(sizeof(weight_t) * (size_t)n);
  uint32_t *indeg = (uint32_t *)malloc(sizeof(uint32_t) * (size_t)n);
  node_t *queue = (node_t *)malloc(sizeof(node_t) * (size_t)n);
  int *nh_slots = (int *)malloc(sizeof(int) * (size_t)n);
  if (!ws || !d_buf || !indeg || !queue || !nh_slots) {
    free(d_buf);
    free(indeg);
    free(queue);
    free(nh_slots);
    if (ws)
      bpath_workspace_destroy(ws);
    return BPATH_ISIS_ERR_ALLOC;
  }

  bpath_isis_status st;
  if (isis_is_fast_alg0(&fad, ko)) {
    st = isis_spf_ecmp_ws(ws, topo, root, &fad, NULL, NULL, &topo->igp_csr, 0u,
                          d_buf, indeg, queue, nh_slots, out);
  } else {
    isis_slice_view sv;
    st = isis_build_slice(topo, &fad, ko, &sv);
    if (st == BPATH_ISIS_OK) {
      st = isis_spf_ecmp_ws(ws, topo, root, &fad, sv.node_blocked,
                            sv.arc_blocked, &sv.csr, 0u, d_buf, indeg, queue,
                            nh_slots, out);
      isis_slice_free(&sv);
    }
  }

  free(d_buf);
  free(indeg);
  free(queue);
  free(nh_slots);
  bpath_workspace_destroy(ws);
  return st;
}

typedef struct {
  const bpath_isis_topology *topo;
  node_t root;
  const bpath_isis_fad *fads;
  size_t num_fads;
  bpath_isis_spf_result *results;
} fa_batch_ctx;

static bpath_isis_status fa_batch_worker(uint32_t tid, uint32_t nt, void *arg) {
  fa_batch_ctx *c = (fa_batch_ctx *)arg;
  size_t s = 0u, e = 0u;
  isis_split_range(c->num_fads, tid, nt, &s, &e);
  for (size_t i = s; i < e; i++) {
    bpath_isis_status st =
        bpath_isis_spf_ecmp(c->topo, c->root, &c->fads[i], NULL, &c->results[i]);
    if (st != BPATH_ISIS_OK)
      return st;
  }
  return BPATH_ISIS_OK;
}

bpath_isis_status bpath_isis_flex_algo_batch(
    const bpath_isis_topology *topo, node_t root, const bpath_isis_fad *fads,
    size_t num_fads, uint32_t num_threads, bpath_isis_spf_result *results_out) {
  if (!topo || !fads || !results_out)
    return BPATH_ISIS_ERR_NULL_ARG;
  if (root >= topo->n)
    return BPATH_ISIS_ERR_BAD_NODE;
  if (num_fads == 0u)
    return BPATH_ISIS_OK;
  fa_batch_ctx ctx = {topo, root, fads, num_fads, results_out};
  uint32_t nt = isis_resolve_threads(num_threads, num_fads);
  return isis_run_pool(nt, fa_batch_worker, &ctx);
}

// ---- L1/L2 Inter-Area Nearest ATT Border Discovery ------------------------

bpath_isis_status bpath_isis_nearest_l1l2(const bpath_isis_topology *topo,
                                          bpath_isis_l1_exit *out_exits) {
  if (!topo || !out_exits)
    return BPATH_ISIS_ERR_NULL_ARG;
  node_t n = topo->n;
  node_t *seeds = (node_t *)malloc(sizeof(node_t) * (size_t)n);
  weight_t *d_buf = (weight_t *)malloc(sizeof(weight_t) * (size_t)n);
  node_t *root_buf = (node_t *)malloc(sizeof(node_t) * (size_t)n);
  bpath_workspace *ws = bpath_workspace_create();
  if (!seeds || !d_buf || !root_buf || !ws) {
    free(seeds);
    free(d_buf);
    free(root_buf);
    if (ws)
      bpath_workspace_destroy(ws);
    return BPATH_ISIS_ERR_ALLOC;
  }

  node_t n_seeds = 0u;
  for (node_t v = 0u; v < n; v++) {
    uint32_t fl = topo->node_flags[v];
    if ((fl & (uint32_t)BPATH_ISIS_NODE_ATTACHED) != 0u &&
        (fl & (uint32_t)BPATH_ISIS_NODE_OVERLOAD) == 0u &&
        (fl & (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) == 0u) {
      seeds[n_seeds++] = v;
    }
  }

  if (n_seeds == 0u) {
    for (node_t v = 0u; v < n; v++) {
      out_exits[v].router = v;
      out_exits[v].exit_border = NODE_MAX;
      out_exits[v].dist = BPATH_ISIS_UNREACHABLE;
    }
  } else {
    // Run single-pass multi-source Voronoi on reverse transit CSR so dist(v -> border)
    // is exact even under asymmetric IS-IS link metrics!
    bpath_opts bopts = bpath_opts_default();
    bopts.budget = BPATH_ISIS_BUDGET_W;
    if (bpath_solve_ws(ws, &topo->rev_igp_csr, seeds, NULL, n_seeds, &bopts,
                       d_buf, NULL, root_buf, NULL) != BPATH_OK) {
      free(seeds);
      free(d_buf);
      free(root_buf);
      bpath_workspace_destroy(ws);
      return BPATH_ISIS_ERR_ENGINE;
    }
    for (node_t v = 0u; v < n; v++) {
      out_exits[v].router = v;
      if (d_buf[v] < WEIGHT_MAX && d_buf[v] <= BPATH_ISIS_BUDGET_W) {
        out_exits[v].exit_border = root_buf[v];
        out_exits[v].dist = (uint32_t)d_buf[v];
      } else {
        out_exits[v].exit_border = NODE_MAX;
        out_exits[v].dist = BPATH_ISIS_UNREACHABLE;
      }
    }
  }

  free(seeds);
  free(d_buf);
  free(root_buf);
  bpath_workspace_destroy(ws);
  return BPATH_ISIS_OK;
}

// ---- Exact Hop-by-Hop ECMP Demand Matrix Routing & Fortz-Thorup Cost ------

// Standard Fortz & Thorup (IEEE JSAC 2000) piecewise-linear convex link cost.
static double isis_fortz_thorup_arc_cost(double load, double cap) {
  if (cap <= 0.0)
    cap = 1.0;
  double u = load / cap;
  double c = load;
  if (u > (1.0 / 3.0))
    c += 2.0 * (load - (1.0 / 3.0) * cap);
  if (u > (2.0 / 3.0))
    c += 7.0 * (load - (2.0 / 3.0) * cap);
  if (u > 0.9)
    c += 60.0 * (load - 0.9 * cap);
  if (u > 1.0)
    c += 430.0 * (load - 1.0 * cap);
  if (u > 1.1)
    c += 4500.0 * (load - 1.1 * cap);
  return c;
}

typedef struct {
  node_t src;
  node_t dst;
  double mbps;
} isis_sorted_demand;

static int cmp_demand_by_src(const void *a, const void *b) {
  const isis_sorted_demand *da = (const isis_sorted_demand *)a;
  const isis_sorted_demand *db = (const isis_sorted_demand *)b;
  if (da->src != db->src)
    return (da->src < db->src) ? -1 : 1;
  if (da->dst != db->dst)
    return (da->dst < db->dst) ? -1 : 1;
  return 0;
}

typedef struct {
  weight_t *d_buf;
  uint32_t *dist;
  uint32_t *indeg;
  node_t *topo_q;
  node_t *topo_pos;
  node_t *in_offset;
  node_t *in_src;
  node_t *in_full_arc;
  uint32_t *stamp;
  node_t *anc_list;
  double *node_flow;
  uint32_t gen;
} isis_ecmp_scratch;

static bpath_isis_status isis_ecmp_scratch_init(node_t n, node_t m_full,
                                                isis_ecmp_scratch *sc) {
  memset(sc, 0, sizeof(*sc));
  size_t nz = n ? (size_t)n : 1u;
  size_t mz = m_full ? (size_t)m_full : 1u;
  sc->d_buf = (weight_t *)malloc(sizeof(weight_t) * nz);
  sc->dist = (uint32_t *)malloc(sizeof(uint32_t) * nz);
  sc->indeg = (uint32_t *)malloc(sizeof(uint32_t) * nz);
  sc->topo_q = (node_t *)malloc(sizeof(node_t) * nz);
  sc->topo_pos = (node_t *)malloc(sizeof(node_t) * nz);
  sc->in_offset = (node_t *)malloc(sizeof(node_t) * (nz + 1u));
  sc->in_src = (node_t *)malloc(sizeof(node_t) * mz);
  sc->in_full_arc = (node_t *)malloc(sizeof(node_t) * mz);
  sc->stamp = (uint32_t *)calloc(nz, sizeof(uint32_t));
  sc->anc_list = (node_t *)malloc(sizeof(node_t) * nz);
  sc->node_flow = (double *)calloc(nz, sizeof(double));
  sc->gen = 1u;
  if (!sc->d_buf || !sc->dist || !sc->indeg || !sc->topo_q || !sc->topo_pos ||
      !sc->in_offset || !sc->in_src || !sc->in_full_arc || !sc->stamp ||
      !sc->anc_list || !sc->node_flow) {
    return BPATH_ISIS_ERR_ALLOC;
  }
  return BPATH_ISIS_OK;
}

static void isis_ecmp_scratch_free(isis_ecmp_scratch *sc) {
  if (!sc)
    return;
  free(sc->d_buf);
  free(sc->dist);
  free(sc->indeg);
  free(sc->topo_q);
  free(sc->topo_pos);
  free(sc->in_offset);
  free(sc->in_src);
  free(sc->in_full_arc);
  free(sc->stamp);
  free(sc->anc_list);
  free(sc->node_flow);
  memset(sc, 0, sizeof(*sc));
}

// Evaluates all demands sharing the same `root` source, accumulating flow onto
// `arc_load[0..m_full)` using exact hop-by-hop router ECMP (honoring max_ecmp).
static bpath_isis_status isis_route_root_group(
    bpath_workspace *ws, const bpath_isis_topology *topo,
    const CSRGraph *transit_csr, const uint8_t *node_blocked,
    const uint8_t *arc_blocked, const uint32_t *metric_override,
    const bpath_isis_fad *fad, uint32_t extra_bpath_flags, node_t root,
    const isis_sorted_demand *dems, size_t n_dems, isis_ecmp_scratch *sc,
    double *arc_load, double *delivered_out, double *dropped_out,
    uint32_t *unreach_cnt_out) {
  node_t n = topo->n;
  uint32_t max_ecmp =
      (fad->max_ecmp == 0u || fad->max_ecmp > 64u) ? 64u : fad->max_ecmp;

  bpath_isis_status st = isis_solve_root_distances(
      ws, topo, transit_csr, node_blocked, arc_blocked, root, fad,
      extra_bpath_flags, sc->d_buf, NULL);
  if (st != BPATH_ISIS_OK)
    return st;

  node_t reach_cnt = 0u;
  for (node_t v = 0u; v < n; v++) {
    sc->indeg[v] = 0u;
    sc->topo_pos[v] = NODE_MAX;
    if (sc->d_buf[v] < WEIGHT_MAX && sc->d_buf[v] <= BPATH_ISIS_BUDGET_W &&
        (!node_blocked || !node_blocked[v])) {
      sc->dist[v] = (uint32_t)sc->d_buf[v];
      reach_cnt++;
    } else {
      sc->dist[v] = BPATH_ISIS_UNREACHABLE;
    }
  }

  if (sc->dist[root] == BPATH_ISIS_UNREACHABLE) {
    for (size_t i = 0u; i < n_dems; i++) {
      if (dems[i].src != dems[i].dst && dems[i].mbps > 0.0) {
        *dropped_out += dems[i].mbps;
        (*unreach_cnt_out)++;
      }
    }
    return BPATH_ISIS_OK;
  }

  // Count tight incoming edges per vertex & build compact tight-incoming CSR.
  for (node_t u = 0u; u < n; u++) {
    uint32_t du = sc->dist[u];
    if (du == BPATH_ISIS_UNREACHABLE)
      continue;
    if (u != root &&
        (topo->node_flags[u] & (uint32_t)BPATH_ISIS_NODE_OVERLOAD) != 0u)
      continue;
    for (node_t e = topo->full_csr.offset[u];
         e < topo->full_csr.offset[u + 1u]; e++) {
      if (arc_blocked && arc_blocked[e])
        continue;
      const bpath_isis_arc_meta *am = &topo->arcs[e];
      node_t v = am->v;
      if (sc->dist[v] == BPATH_ISIS_UNREACHABLE)
        continue;
      if (!isis_arc_affinity_ok(am->affinity_mask, fad))
        continue;
      uint32_t w = metric_override ? metric_override[am->bidir_pair_id]
                                   : isis_arc_metric(am, fad->metric_type);
      if ((uint64_t)du + (uint64_t)w == (uint64_t)sc->dist[v])
        sc->indeg[v]++;
    }
  }

  sc->in_offset[0] = 0u;
  for (node_t v = 0u; v < n; v++)
    sc->in_offset[v + 1u] = sc->in_offset[v] + sc->indeg[v];

  // Reuse topo_pos temporarily as write cursor into in_src / in_full_arc.
  for (node_t v = 0u; v < n; v++)
    sc->topo_pos[v] = sc->in_offset[v];

  for (node_t u = 0u; u < n; u++) {
    uint32_t du = sc->dist[u];
    if (du == BPATH_ISIS_UNREACHABLE)
      continue;
    if (u != root &&
        (topo->node_flags[u] & (uint32_t)BPATH_ISIS_NODE_OVERLOAD) != 0u)
      continue;
    for (node_t e = topo->full_csr.offset[u];
         e < topo->full_csr.offset[u + 1u]; e++) {
      if (arc_blocked && arc_blocked[e])
        continue;
      const bpath_isis_arc_meta *am = &topo->arcs[e];
      node_t v = am->v;
      if (sc->dist[v] == BPATH_ISIS_UNREACHABLE)
        continue;
      if (!isis_arc_affinity_ok(am->affinity_mask, fad))
        continue;
      uint32_t w = metric_override ? metric_override[am->bidir_pair_id]
                                   : isis_arc_metric(am, fad->metric_type);
      if ((uint64_t)du + (uint64_t)w == (uint64_t)sc->dist[v]) {
        node_t wp = sc->topo_pos[v]++;
        sc->in_src[wp] = u;
        sc->in_full_arc[wp] = e;
      }
    }
  }

  // Kahn topological pass.
  node_t qh = 0u, qt = 0u;
  for (node_t v = 0u; v < n; v++) {
    sc->topo_pos[v] = NODE_MAX;
    if (sc->dist[v] != BPATH_ISIS_UNREACHABLE && sc->indeg[v] == 0u)
      sc->topo_q[qt++] = v;
  }
  while (qh < qt) {
    node_t u = sc->topo_q[qh];
    sc->topo_pos[u] = qh;
    qh++;
    if (u != root &&
        (topo->node_flags[u] & (uint32_t)BPATH_ISIS_NODE_OVERLOAD) != 0u)
      continue;
    uint32_t du = sc->dist[u];
    for (node_t e = topo->full_csr.offset[u];
         e < topo->full_csr.offset[u + 1u]; e++) {
      if (arc_blocked && arc_blocked[e])
        continue;
      const bpath_isis_arc_meta *am = &topo->arcs[e];
      node_t v = am->v;
      if (sc->dist[v] == BPATH_ISIS_UNREACHABLE)
        continue;
      if (!isis_arc_affinity_ok(am->affinity_mask, fad))
        continue;
      uint32_t w = metric_override ? metric_override[am->bidir_pair_id]
                                   : isis_arc_metric(am, fad->metric_type);
      if ((uint64_t)du + (uint64_t)w == (uint64_t)sc->dist[v]) {
        sc->indeg[v]--;
        if (sc->indeg[v] == 0u)
          sc->topo_q[qt++] = v;
      }
    }
  }
  if (qt != reach_cnt)
    return BPATH_ISIS_ERR_CYCLE_ZERO;

  // Sublinear generation-stamped hop-by-hop ECMP flow push per demand.
  for (size_t di = 0u; di < n_dems; di++) {
    node_t dst = dems[di].dst;
    double mbps = dems[di].mbps;
    if (mbps <= 0.0 || dst == root)
      continue;
    if (dst >= n || sc->dist[dst] == BPATH_ISIS_UNREACHABLE) {
      *dropped_out += mbps;
      (*unreach_cnt_out)++;
      continue;
    }

    *delivered_out += mbps;
    sc->gen++;
    if (sc->gen == 0u) {
      memset(sc->stamp, 0, sizeof(uint32_t) * (size_t)n);
      sc->gen = 1u;
    }
    uint32_t gen = sc->gen;

    // Backward mark over tight incoming edges from `dst` -> touches ONLY
    // vertices on shortest paths from `root` to `dst` (~5-15 nodes!).
    node_t anc_len = 0u;
    sc->stamp[dst] = gen;
    sc->anc_list[anc_len++] = dst;
    for (node_t ai = 0u; ai < anc_len; ai++) {
      node_t v = sc->anc_list[ai];
      for (node_t ip = sc->in_offset[v]; ip < sc->in_offset[v + 1u]; ip++) {
        node_t u = sc->in_src[ip];
        if (sc->stamp[u] != gen) {
          sc->stamp[u] = gen;
          sc->anc_list[anc_len++] = u;
        }
      }
    }

    // Sort visited diamond vertices by ascending topo_pos[u].
    for (node_t i = 1u; i < anc_len; i++) {
      node_t kv = sc->anc_list[i];
      node_t kp = sc->topo_pos[kv];
      node_t j = i;
      while (j > 0u && sc->topo_pos[sc->anc_list[j - 1u]] > kp) {
        sc->anc_list[j] = sc->anc_list[j - 1u];
        j--;
      }
      sc->anc_list[j] = kv;
    }

    for (node_t i = 0u; i < anc_len; i++)
      sc->node_flow[sc->anc_list[i]] = 0.0;
    sc->node_flow[root] = mbps;

    // Forward hop-by-hop ECMP split across tight outgoing arcs reaching `dst`.
    for (node_t i = 0u; i < anc_len; i++) {
      node_t u = sc->anc_list[i];
      if (u == dst)
        continue;
      double f = sc->node_flow[u];
      if (f <= 0.0)
        continue;
      if (u != root &&
          (topo->node_flags[u] & (uint32_t)BPATH_ISIS_NODE_OVERLOAD) != 0u)
        continue;

      uint32_t du = sc->dist[u];
      node_t out_arcs[64];
      uint32_t deg = 0u;
      int u_is_psn =
          (topo->node_flags[u] & (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) != 0u;
      uint32_t cap = u_is_psn ? 64u : max_ecmp;

      for (node_t e = topo->full_csr.offset[u];
           e < topo->full_csr.offset[u + 1u] && deg < cap; e++) {
        if (arc_blocked && arc_blocked[e])
          continue;
        const bpath_isis_arc_meta *am = &topo->arcs[e];
        node_t v = am->v;
        if (sc->stamp[v] != gen)
          continue;
        if (!isis_arc_affinity_ok(am->affinity_mask, fad))
          continue;
        uint32_t w = metric_override ? metric_override[am->bidir_pair_id]
                                     : isis_arc_metric(am, fad->metric_type);
        if ((uint64_t)du + (uint64_t)w == (uint64_t)sc->dist[v])
          out_arcs[deg++] = e;
      }
      if (deg > 0u) {
        double share = f / (double)deg;
        for (uint32_t k = 0u; k < deg; k++) {
          node_t e = out_arcs[k];
          arc_load[e] += share;
          sc->node_flow[topo->arcs[e].v] += share;
        }
      }
    }
  }
  return BPATH_ISIS_OK;
}

typedef struct {
  node_t root;
  size_t offset;
  size_t len;
} isis_demand_group;

typedef struct {
  const bpath_isis_topology *topo;
  const CSRGraph *transit_csr;
  const uint8_t *node_blocked;
  const uint8_t *arc_blocked;
  const bpath_isis_fad *fad;
  const isis_sorted_demand *dems;
  const isis_demand_group *groups;
  size_t num_groups;
  double **thread_loads;
  double *thread_delivered;
  double *thread_dropped;
  uint32_t *thread_unreach;
} route_pool_ctx;

static bpath_isis_status route_pool_worker(uint32_t tid, uint32_t nt,
                                           void *arg) {
  route_pool_ctx *c = (route_pool_ctx *)arg;
  size_t s = 0u, e = 0u;
  isis_split_range(c->num_groups, tid, nt, &s, &e);
  if (s >= e)
    return BPATH_ISIS_OK;

  bpath_workspace *ws = bpath_workspace_create();
  isis_ecmp_scratch sc;
  memset(&sc, 0, sizeof(sc));
  if (!ws || isis_ecmp_scratch_init(c->topo->n, c->topo->full_csr.m, &sc) !=
                 BPATH_ISIS_OK) {
    isis_ecmp_scratch_free(&sc);
    if (ws)
      bpath_workspace_destroy(ws);
    return BPATH_ISIS_ERR_ALLOC;
  }

  bpath_isis_status st = BPATH_ISIS_OK;
  for (size_t gi = s; gi < e; gi++) {
    st = isis_route_root_group(
        ws, c->topo, c->transit_csr, c->node_blocked, c->arc_blocked, NULL,
        c->fad, 0u, c->groups[gi].root, c->dems + c->groups[gi].offset,
        c->groups[gi].len, &sc, c->thread_loads[tid], &c->thread_delivered[tid],
        &c->thread_dropped[tid], &c->thread_unreach[tid]);
    if (st != BPATH_ISIS_OK)
      break;
  }

  isis_ecmp_scratch_free(&sc);
  bpath_workspace_destroy(ws);
  return st;
}

static void isis_summarize_loads(const bpath_isis_topology *topo,
                                 const uint8_t *arc_blocked,
                                 const double *arc_load, double delivered,
                                 double dropped, uint32_t unreach_cnt,
                                 double elapsed_ms,
                                 bpath_isis_traffic_summary *sum) {
  memset(sum, 0, sizeof(*sum));
  sum->worst_arc = NODE_MAX;
  sum->delivered_mbps = delivered;
  sum->dropped_mbps = dropped;
  sum->unreachable_demands = unreach_cnt;
  sum->elapsed_ms = elapsed_ms;

  double ft_cost = dropped * 10000.0;
  for (node_t e = 0u; e < topo->full_csr.m; e++) {
    if (arc_blocked && arc_blocked[e])
      continue;
    if ((topo->node_flags[topo->arcs[e].u] &
         (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) != 0u)
      continue;
    double ld = arc_load[e];
    double cap = topo->arcs[e].capacity_mbps;
    double util = (cap > 0.0) ? (ld * 100.0 / cap) : 0.0;
    if (util > sum->max_utilization_pct || sum->worst_arc == NODE_MAX) {
      sum->max_utilization_pct = util;
      sum->worst_arc = e;
    }
    if (ld > cap + 1.0e-9)
      sum->congested_arcs++;
    ft_cost += isis_fortz_thorup_arc_cost(ld, cap);
  }
  sum->fortz_thorup_cost = ft_cost;
}

bpath_isis_status bpath_isis_route_demands(
    const bpath_isis_topology *topo, const bpath_isis_fad *fad_in,
    const bpath_isis_knockout *ko, const bpath_isis_demand *demands,
    size_t num_demands, uint32_t num_threads, double *arc_load_out,
    bpath_isis_traffic_summary *summary_out) {
  if (!topo || !summary_out || (num_demands > 0u && !demands))
    return BPATH_ISIS_ERR_NULL_ARG;

  double t0 = isis_now_ms();
  node_t m_full = topo->full_csr.m;
  double *loads =
      arc_load_out ? arc_load_out
                   : (double *)calloc(m_full ? (size_t)m_full : 1u,
                                      sizeof(double));
  if (!loads)
    return BPATH_ISIS_ERR_ALLOC;
  if (arc_load_out && m_full > 0u)
    memset(arc_load_out, 0, sizeof(double) * (size_t)m_full);

  if (num_demands == 0u) {
    isis_summarize_loads(topo, NULL, loads, 0.0, 0.0, 0u, isis_now_ms() - t0,
                         summary_out);
    if (!arc_load_out)
      free(loads);
    return BPATH_ISIS_OK;
  }

  isis_sorted_demand *sd =
      (isis_sorted_demand *)malloc(sizeof(*sd) * num_demands);
  if (!sd) {
    if (!arc_load_out)
      free(loads);
    return BPATH_ISIS_ERR_ALLOC;
  }
  for (size_t i = 0u; i < num_demands; i++) {
    if (demands[i].src >= topo->n || demands[i].dst >= topo->n) {
      free(sd);
      if (!arc_load_out)
        free(loads);
      return BPATH_ISIS_ERR_BAD_NODE;
    }
    sd[i].src = demands[i].src;
    sd[i].dst = demands[i].dst;
    sd[i].mbps = demands[i].mbps;
  }
  qsort(sd, num_demands, sizeof(*sd), cmp_demand_by_src);

  isis_demand_group *groups =
      (isis_demand_group *)malloc(sizeof(*groups) * num_demands);
  if (!groups) {
    free(sd);
    if (!arc_load_out)
      free(loads);
    return BPATH_ISIS_ERR_ALLOC;
  }
  size_t n_groups = 0u;
  for (size_t i = 0u; i < num_demands;) {
    size_t j = i + 1u;
    while (j < num_demands && sd[j].src == sd[i].src)
      j++;
    groups[n_groups].root = sd[i].src;
    groups[n_groups].offset = i;
    groups[n_groups].len = j - i;
    n_groups++;
    i = j;
  }

  bpath_isis_fad fad = fad_in ? *fad_in : bpath_isis_fad_default();
  isis_slice_view sv;
  memset(&sv, 0, sizeof(sv));
  int fast = isis_is_fast_alg0(&fad, ko);
  if (!fast) {
    bpath_isis_status bst = isis_build_slice(topo, &fad, ko, &sv);
    if (bst != BPATH_ISIS_OK) {
      free(groups);
      free(sd);
      if (!arc_load_out)
        free(loads);
      return bst;
    }
  }

  uint32_t nt = isis_resolve_threads(num_threads, n_groups);
  double **t_loads = (double **)calloc((size_t)nt, sizeof(double *));
  double *t_deliv = (double *)calloc((size_t)nt, sizeof(double));
  double *t_drop = (double *)calloc((size_t)nt, sizeof(double));
  uint32_t *t_unr = (uint32_t *)calloc((size_t)nt, sizeof(uint32_t));
  bpath_isis_status st = BPATH_ISIS_OK;
  if (!t_loads || !t_deliv || !t_drop || !t_unr) {
    st = BPATH_ISIS_ERR_ALLOC;
    goto cleanup_route;
  }
  for (uint32_t t = 0u; t < nt; t++) {
    t_loads[t] =
        (double *)calloc(m_full ? (size_t)m_full : 1u, sizeof(double));
    if (!t_loads[t]) {
      st = BPATH_ISIS_ERR_ALLOC;
      goto cleanup_route;
    }
  }

  {
    route_pool_ctx pctx = {topo,
                           fast ? &topo->igp_csr : &sv.csr,
                           fast ? NULL : sv.node_blocked,
                           fast ? NULL : sv.arc_blocked,
                           &fad,
                           sd,
                           groups,
                           n_groups,
                           t_loads,
                           t_deliv,
                           t_drop,
                           t_unr};
    st = isis_run_pool(nt, route_pool_worker, &pctx);
  }

  if (st == BPATH_ISIS_OK) {
    double deliv = 0.0;
    double drop = 0.0;
    uint32_t unr = 0u;
    for (uint32_t t = 0u; t < nt; t++) {
      deliv += t_deliv[t];
      drop += t_drop[t];
      unr += t_unr[t];
      for (node_t e = 0u; e < m_full; e++)
        loads[e] += t_loads[t][e];
    }
    isis_summarize_loads(topo, fast ? NULL : sv.arc_blocked, loads, deliv, drop,
                         unr, isis_now_ms() - t0, summary_out);
  }

cleanup_route:
  if (t_loads) {
    for (uint32_t t = 0u; t < nt; t++)
      free(t_loads[t]);
    free((void *)t_loads);
  }
  free(t_deliv);
  free(t_drop);
  free(t_unr);
  if (!fast)
    isis_slice_free(&sv);
  free(groups);
  free(sd);
  if (!arc_load_out)
    free(loads);
  return st;
}

// ---- RFC 9855 TI-LFA Repair Synthesis & MSD Audit -------------------------

// Build reverse CSR of an arbitrary forward CSRGraph.
static bpath_isis_status isis_build_rev_csr(const CSRGraph *fwd,
                                            CSRGraph *rev_out) {
  memset(rev_out, 0, sizeof(*rev_out));
  node_t n = fwd->n;
  node_t m = fwd->m;
  rev_out->n = n;
  rev_out->m = m;
  rev_out->mean_weight = fwd->mean_weight;
  rev_out->offset = (node_t *)calloc((size_t)n + 1u, sizeof(node_t));
  rev_out->edges = (Edge *)calloc(m ? (size_t)m : 1u, sizeof(Edge));
  node_t *cur = (node_t *)calloc((size_t)n + 1u, sizeof(node_t));
  if (!rev_out->offset || !rev_out->edges || !cur) {
    free(rev_out->offset);
    free(rev_out->edges);
    free(cur);
    memset(rev_out, 0, sizeof(*rev_out));
    return BPATH_ISIS_ERR_ALLOC;
  }
  for (node_t u = 0u; u < n; u++) {
    for (node_t e = fwd->offset[u]; e < fwd->offset[u + 1u]; e++)
      rev_out->offset[fwd->edges[e].v + 1u]++;
  }
  for (node_t i = 0u; i < n; i++) {
    rev_out->offset[i + 1u] += rev_out->offset[i];
    cur[i] = rev_out->offset[i];
  }
  for (node_t u = 0u; u < n; u++) {
    for (node_t e = fwd->offset[u]; e < fwd->offset[u + 1u]; e++) {
      node_t v = fwd->edges[e].v;
      node_t rp = cur[v]++;
      rev_out->edges[rp].v = u;
      rev_out->edges[rp].w = fwd->edges[e].w;
    }
  }
  free(cur);
  return BPATH_ISIS_OK;
}

typedef struct {
  node_t a;
  node_t b;
  uint32_t w;
} isis_failed_arc;

// Check whether every pre-failure shortest walk from `u` to `v` (given known
// post-convergence path length `delta_uv`) strictly avoids all failed arcs in
// `f_arcs[0..n_farcs)` using precomputed endpoint distance tables:
//   d_to_a[k][u] = d_pre(u, f_arcs[k].a)
//   d_from_b[k][v] = d_pre(f_arcs[k].b, v)
static int isis_avoids_failure_uv(node_t u, node_t v, uint32_t delta_uv,
                                  const isis_failed_arc *f_arcs, size_t n_farcs,
                                  uint32_t *const *d_to_a,
                                  uint32_t *const *d_from_b) {
  for (size_t k = 0u; k < n_farcs; k++) {
    uint32_t d1 = d_to_a[k][u];
    uint32_t d2 = d_from_b[k][v];
    if (d1 != BPATH_ISIS_UNREACHABLE && d2 != BPATH_ISIS_UNREACHABLE) {
      uint64_t via_f =
          (uint64_t)d1 + (uint64_t)f_arcs[k].w + (uint64_t)d2;
      if (via_f <= (uint64_t)delta_uv)
        return 0;
    }
  }
  return 1;
}

static node_t isis_find_full_arc(const bpath_isis_topology *topo,
                                 const bpath_isis_fad *fad,
                                 const uint8_t *arc_blocked, node_t u,
                                 node_t v, uint32_t want_w) {
  for (node_t e = topo->full_csr.offset[u];
       e < topo->full_csr.offset[u + 1u]; e++) {
    if (arc_blocked && arc_blocked[e])
      continue;
    const bpath_isis_arc_meta *am = &topo->arcs[e];
    if (am->v == v && isis_arc_affinity_ok(am->affinity_mask, fad) &&
        isis_arc_metric(am, fad->metric_type) == want_w)
      return e;
  }
  // Fallback if `u -> P -> v` crosses a LAN pseudonode: return `u -> P` arc.
  for (node_t e = topo->full_csr.offset[u];
       e < topo->full_csr.offset[u + 1u]; e++) {
    if (arc_blocked && arc_blocked[e])
      continue;
    const bpath_isis_arc_meta *am = &topo->arcs[e];
    node_t p = am->v;
    if ((topo->node_flags[p] & (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) == 0u)
      continue;
    if (!isis_arc_affinity_ok(am->affinity_mask, fad) ||
        isis_arc_metric(am, fad->metric_type) != want_w)
      continue;
    for (node_t ep = topo->full_csr.offset[p];
         ep < topo->full_csr.offset[p + 1u]; ep++) {
      if ((!arc_blocked || !arc_blocked[ep]) && topo->arcs[ep].v == v)
        return e;
    }
  }
  return NODE_MAX;
}

bpath_isis_status bpath_isis_tilfa_audit(
    const bpath_isis_topology *topo, node_t plr, const bpath_isis_fad *fad_in,
    bpath_isis_protect_mode mode, bpath_isis_tilfa_entry *entries_out,
    size_t entries_cap, size_t *entries_len_out,
    bpath_isis_tilfa_summary *summary_out) {
  if (!topo || !summary_out)
    return BPATH_ISIS_ERR_NULL_ARG;
  if (plr >= topo->n)
    return BPATH_ISIS_ERR_BAD_NODE;

  double t0 = isis_now_ms();
  memset(summary_out, 0, sizeof(*summary_out));
  if (entries_len_out)
    *entries_len_out = 0u;

  if ((topo->node_flags[plr] & (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) != 0u) {
    summary_out->elapsed_ms = isis_now_ms() - t0;
    return BPATH_ISIS_OK;
  }

  bpath_isis_fad fad = fad_in ? *fad_in : bpath_isis_fad_default();
  fad.max_ecmp = 1u; // Protect deterministic primary next-hop per destination
  node_t n = topo->n;
  uint8_t plr_msd = topo->node_msds[plr] ? topo->node_msds[plr] : 16u;

  bpath_isis_spf_result pre_spf;
  bpath_isis_status st = bpath_isis_spf_result_alloc(n, &pre_spf);
  if (st != BPATH_ISIS_OK)
    return st;
  st = bpath_isis_spf_ecmp(topo, plr, &fad, NULL, &pre_spf);
  if (st != BPATH_ISIS_OK) {
    bpath_isis_spf_result_free(&pre_spf);
    return st;
  }

  // Build base pre-failure slice CSR and its reverse CSR for exact P/Q checks.
  isis_slice_view base_sv;
  st = isis_build_slice(topo, &fad, NULL, &base_sv);
  if (st != BPATH_ISIS_OK) {
    bpath_isis_spf_result_free(&pre_spf);
    return st;
  }
  CSRGraph base_rev;
  st = isis_build_rev_csr(&base_sv.csr, &base_rev);
  if (st != BPATH_ISIS_OK) {
    isis_slice_free(&base_sv);
    bpath_isis_spf_result_free(&pre_spf);
    return st;
  }

  // Collect unique primary next-hops used by PLR across reachable routers.
  node_t *uniq_nhs = (node_t *)malloc(sizeof(node_t) * (size_t)n);
  bpath_workspace *ws = bpath_workspace_create();
  weight_t *d_post_w = (weight_t *)malloc(sizeof(weight_t) * (size_t)n);
  node_t *pr_post = (node_t *)malloc(sizeof(node_t) * (size_t)n);
  weight_t *d_tmp_w = (weight_t *)malloc(sizeof(weight_t) * (size_t)n);
  node_t *raw_path = (node_t *)malloc(sizeof(node_t) * (size_t)n);
  node_t *rtr_path = (node_t *)malloc(sizeof(node_t) * (size_t)n);
  uint32_t *rtr_dist = (uint32_t *)malloc(sizeof(uint32_t) * (size_t)n);
  if (!uniq_nhs || !ws || !d_post_w || !pr_post || !d_tmp_w || !raw_path ||
      !rtr_path || !rtr_dist) {
    free(uniq_nhs);
    free(d_post_w);
    free(pr_post);
    free(d_tmp_w);
    free(raw_path);
    free(rtr_path);
    free(rtr_dist);
    if (ws)
      bpath_workspace_destroy(ws);
    free(base_rev.offset);
    free(base_rev.edges);
    isis_slice_free(&base_sv);
    bpath_isis_spf_result_free(&pre_spf);
    return BPATH_ISIS_ERR_ALLOC;
  }

  size_t n_nhs = 0u;
  for (node_t dst = 0u; dst < n; dst++) {
    if (dst == plr || pre_spf.dist[dst] == BPATH_ISIS_UNREACHABLE)
      continue;
    if ((topo->node_flags[dst] & (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) != 0u)
      continue;
    node_t nh = pre_spf.first_nh[dst];
    if (nh == NODE_MAX)
      continue;
    int seen = 0;
    for (size_t i = 0u; i < n_nhs; i++) {
      if (uniq_nhs[i] == nh) {
        seen = 1;
        break;
      }
    }
    if (!seen)
      uniq_nhs[n_nhs++] = nh;
  }

  size_t out_idx = 0u;
  for (size_t ni = 0u; ni < n_nhs; ni++) {
    node_t prim_nh = uniq_nhs[ni];

    // Runs up to 2 sub-passes in NODE mode: sub=0 protects node `prim_nh` for
    // dst != prim_nh; sub=1 falls back to link protection when dst == prim_nh.
    int max_sub = (mode == BPATH_ISIS_PROTECT_NODE) ? 2 : 1;
    for (int sub = 0; sub < max_sub; sub++) {
      bpath_isis_protect_mode eff_mode =
          (sub == 1) ? BPATH_ISIS_PROTECT_LINK : mode;

      // Determine primary SRLG or minimum-metric primary link pair (plr <-> prim_nh).
      uint32_t prim_srlg = 0u;
      uint32_t best_link_w = UINT32_MAX;
      node_t best_e = NODE_MAX;
      for (node_t e = topo->full_csr.offset[plr];
           e < topo->full_csr.offset[plr + 1u]; e++) {
        if (base_sv.arc_blocked[e])
          continue;
        const bpath_isis_arc_meta *am = &topo->arcs[e];
        node_t v = am->v;
        int hits_nh = (v == prim_nh);
        if (!hits_nh &&
            (topo->node_flags[v] & (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) !=
                0u) {
          for (node_t ep = topo->full_csr.offset[v];
               ep < topo->full_csr.offset[v + 1u]; ep++) {
            if (!base_sv.arc_blocked[ep] && topo->arcs[ep].v == prim_nh) {
              hits_nh = 1;
              break;
            }
          }
        }
        if (hits_nh) {
          uint32_t lw = isis_arc_metric(am, fad.metric_type);
          if (lw < best_link_w) {
            best_link_w = lw;
            best_e = e;
            prim_srlg = am->srlg_id;
          }
        }
      }
      node_t ko_arcs[4];
      size_t n_ko_arcs = 0u;
      if (best_e != NODE_MAX) {
        ko_arcs[n_ko_arcs++] = best_e;
        if (topo->arcs[best_e].rev_arc != NODE_MAX)
          ko_arcs[n_ko_arcs++] = topo->arcs[best_e].rev_arc;
      }

      bpath_isis_knockout ko;
      memset(&ko, 0, sizeof(ko));
      if (eff_mode == BPATH_ISIS_PROTECT_NODE) {
        ko.failed_nodes = &prim_nh;
        ko.num_failed_nodes = 1u;
      } else if (eff_mode == BPATH_ISIS_PROTECT_SRLG && prim_srlg != 0u) {
        ko.failed_srlg_id = prim_srlg;
      } else {
        ko.failed_full_arcs = ko_arcs;
        ko.num_failed_arcs = n_ko_arcs;
      }

      isis_slice_view post_sv;
      st = isis_build_slice(topo, &fad, &ko, &post_sv);
      if (st != BPATH_ISIS_OK)
        goto fail_tilfa;

      // Post-convergence SPT from PLR (recording single predecessor pr_post).
      bpath_opts bopts = bpath_opts_default();
      bopts.budget = BPATH_ISIS_BUDGET_W;
      bopts.flags = fad.bpath_flags;
      if (bpath_solve_ws(ws, &post_sv.csr, &plr, NULL, 1u, &bopts, d_post_w,
                         pr_post, NULL, NULL) != BPATH_OK) {
        isis_slice_free(&post_sv);
        st = BPATH_ISIS_ERR_ENGINE;
        goto fail_tilfa;
      }

      // Collect failed directed arcs (in base_sv) and precompute exact
      // endpoint forward/reverse pre-failure distance tables!
      size_t f_cap = 0u;
      for (node_t e = 0u; e < topo->full_csr.m; e++) {
        if (!base_sv.arc_blocked[e] && post_sv.arc_blocked[e])
          f_cap++;
      }
      isis_failed_arc *f_arcs =
          (isis_failed_arc *)calloc(f_cap ? f_cap : 1u, sizeof(*f_arcs));
      node_t *uniq_eps =
          (node_t *)malloc(sizeof(node_t) * (f_cap * 2u + 2u));
      if (!f_arcs || !uniq_eps) {
        free(f_arcs);
        free(uniq_eps);
        isis_slice_free(&post_sv);
        st = BPATH_ISIS_ERR_ALLOC;
        goto fail_tilfa;
      }

      size_t n_farcs = 0u;
      size_t n_eps = 0u;
      if (eff_mode == BPATH_ISIS_PROTECT_NODE) {
        // Every walk hitting failed node `prim_nh` visits `prim_nh` with 0
        // internal vertex cost: a single synthetic arc (prim_nh -> prim_nh, 0)
        // captures ALL incident arcs in 2 SPFs total!
        f_arcs[0].a = prim_nh;
        f_arcs[0].b = prim_nh;
        f_arcs[0].w = 0u;
        n_farcs = 1u;
        uniq_eps[0] = prim_nh;
        n_eps = 1u;
      } else {
        for (node_t e = 0u; e < topo->full_csr.m; e++) {
          if (!base_sv.arc_blocked[e] && post_sv.arc_blocked[e]) {
            f_arcs[n_farcs].a = topo->arcs[e].u;
            f_arcs[n_farcs].b = topo->arcs[e].v;
            f_arcs[n_farcs].w =
                isis_arc_metric(&topo->arcs[e], fad.metric_type);
            node_t ea = f_arcs[n_farcs].a;
            node_t eb = f_arcs[n_farcs].b;
            n_farcs++;
            int sa = 0, sb = 0;
            for (size_t q = 0u; q < n_eps; q++) {
              if (uniq_eps[q] == ea)
                sa = 1;
              if (uniq_eps[q] == eb)
                sb = 1;
            }
            if (!sa)
              uniq_eps[n_eps++] = ea;
            if (!sb && eb != ea)
              uniq_eps[n_eps++] = eb;
          }
        }
      }

      uint32_t **ep_fwd = (uint32_t **)calloc(n_eps ? n_eps : 1u,
                                              sizeof(uint32_t *));
      uint32_t **ep_rev = (uint32_t **)calloc(n_eps ? n_eps : 1u,
                                              sizeof(uint32_t *));
      uint32_t **d_to_a = (uint32_t **)calloc(n_farcs ? n_farcs : 1u,
                                              sizeof(uint32_t *));
      uint32_t **d_from_b = (uint32_t **)calloc(n_farcs ? n_farcs : 1u,
                                                sizeof(uint32_t *));
      if (!ep_fwd || !ep_rev || !d_to_a || !d_from_b) {
        free((void *)ep_fwd);
        free((void *)ep_rev);
        free((void *)d_to_a);
        free((void *)d_from_b);
        free(f_arcs);
        free(uniq_eps);
        isis_slice_free(&post_sv);
        st = BPATH_ISIS_ERR_ALLOC;
        goto fail_tilfa;
      }

      for (size_t q = 0u; q < n_eps; q++) {
        ep_fwd[q] = (uint32_t *)malloc(sizeof(uint32_t) * (size_t)n);
        ep_rev[q] = (uint32_t *)malloc(sizeof(uint32_t) * (size_t)n);
        if (!ep_fwd[q] || !ep_rev[q]) {
          st = BPATH_ISIS_ERR_ALLOC;
          break;
        }
        node_t ep = uniq_eps[q];
        if (bpath_solve_ws(ws, &base_sv.csr, &ep, NULL, 1u, &bopts, d_tmp_w,
                           NULL, NULL, NULL) != BPATH_OK) {
          st = BPATH_ISIS_ERR_ENGINE;
          break;
        }
        for (node_t v = 0u; v < n; v++)
          ep_fwd[q][v] = (d_tmp_w[v] < WEIGHT_MAX &&
                          d_tmp_w[v] <= BPATH_ISIS_BUDGET_W)
                             ? (uint32_t)d_tmp_w[v]
                             : BPATH_ISIS_UNREACHABLE;

        if (bpath_solve_ws(ws, &base_rev, &ep, NULL, 1u, &bopts, d_tmp_w, NULL,
                           NULL, NULL) != BPATH_OK) {
          st = BPATH_ISIS_ERR_ENGINE;
          break;
        }
        for (node_t v = 0u; v < n; v++)
          ep_rev[q][v] = (d_tmp_w[v] < WEIGHT_MAX &&
                          d_tmp_w[v] <= BPATH_ISIS_BUDGET_W)
                             ? (uint32_t)d_tmp_w[v]
                             : BPATH_ISIS_UNREACHABLE;
      }

      if (st == BPATH_ISIS_OK) {
        for (size_t k = 0u; k < n_farcs; k++) {
          for (size_t q = 0u; q < n_eps; q++) {
            if (uniq_eps[q] == f_arcs[k].a)
              d_to_a[k] = ep_rev[q];
            if (uniq_eps[q] == f_arcs[k].b)
              d_from_b[k] = ep_fwd[q];
          }
        }

        // Synthesize minimum-SID post-convergence repair stack per affected dst.
        for (node_t dst = 0u; dst < n; dst++) {
          if (dst == plr || pre_spf.dist[dst] == BPATH_ISIS_UNREACHABLE)
            continue;
          if ((topo->node_flags[dst] &
               (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) != 0u)
            continue;
          if (pre_spf.first_nh[dst] != prim_nh)
            continue;
          if (mode == BPATH_ISIS_PROTECT_NODE) {
            if (sub == 0 && dst == prim_nh)
              continue;
            if (sub == 1 && dst != prim_nh)
              continue;
          }

          bpath_isis_tilfa_entry ent;
          memset(&ent, 0, sizeof(ent));
          ent.dst = dst;
          ent.primary_nh = prim_nh;
          ent.backup_nh = NODE_MAX;
          ent.pre_dist = pre_spf.dist[dst];

          if (d_post_w[dst] >= WEIGHT_MAX ||
              d_post_w[dst] > BPATH_ISIS_BUDGET_W) {
            ent.post_dist = BPATH_ISIS_UNREACHABLE;
            ent.tier = (uint8_t)BPATH_ISIS_TILFA_UNPROTECTED;
            summary_out->unprotected_destinations++;
          } else {
            ent.post_dist = (uint32_t)d_post_w[dst];

            // Reconstruct post-convergence vertex path plr = v_0 -> ... -> dst
            // and project onto real routers rtr_path[0..rk] (rtr_path[0]=plr).
            size_t rlen = 0u;
            node_t cur = dst;
            while (cur != NODE_MAX && rlen < (size_t)n) {
              raw_path[rlen++] = cur;
              if (cur == plr)
                break;
              cur = pr_post[cur];
            }

            size_t k_rtr = 0u;
            for (size_t ri = rlen; ri > 0u; ri--) {
              node_t v = raw_path[ri - 1u];
              if ((topo->node_flags[v] &
                   (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) == 0u) {
                rtr_path[k_rtr] = v;
                rtr_dist[k_rtr] = (uint32_t)d_post_w[v];
                k_rtr++;
              }
            }

            if (k_rtr < 2u) {
              ent.tier = (uint8_t)BPATH_ISIS_TILFA_UNPROTECTED;
              summary_out->unprotected_destinations++;
            } else {
              size_t last = k_rtr - 1u; // rtr_path[last] == dst
              node_t b_nh = rtr_path[1];
              ent.backup_nh = b_nh;

              // Check Q(dst, F) for r_1 (0-SID LFA!).
              uint32_t d_r1_dst = rtr_dist[last] - rtr_dist[1];
              if (isis_avoids_failure_uv(b_nh, dst, d_r1_dst, f_arcs, n_farcs,
                                         d_to_a, d_from_b)) {
                ent.tier = (uint8_t)BPATH_ISIS_TILFA_0SID_LFA;
                ent.sid_count = 0u;
              } else {
                // Search for 1-SID PQ-node r_i in P(b_nh, F) \cap Q(dst, F).
                size_t pq_idx = 0u;
                for (size_t i = 2u; i <= last; i++) {
                  node_t ri = rtr_path[i];
                  uint32_t d_r1_ri = rtr_dist[i] - rtr_dist[1];
                  uint32_t d_ri_dst = rtr_dist[last] - rtr_dist[i];
                  if (isis_avoids_failure_uv(b_nh, ri, d_r1_ri, f_arcs,
                                             n_farcs, d_to_a, d_from_b) &&
                      isis_avoids_failure_uv(ri, dst, d_ri_dst, f_arcs,
                                             n_farcs, d_to_a, d_from_b)) {
                    pq_idx = i;
                    break;
                  }
                }

                if (pq_idx > 0u) {
                  node_t pq = rtr_path[pq_idx];
                  ent.tier = (uint8_t)BPATH_ISIS_TILFA_1SID_NODE;
                  ent.sid_count = 1u;
                  ent.sids[0].kind = (uint8_t)BPATH_ISIS_SID_NODE;
                  ent.sids[0].target_node = pq;
                  ent.sids[0].full_arc = NODE_MAX;
                  ent.sids[0].mpls_sid =
                      topo->node_sids[pq] ? topo->node_sids[pq]
                                          : (uint32_t)(16000u + pq);
                } else if (last >= 2u &&
                           isis_avoids_failure_uv(
                               rtr_path[2], dst, rtr_dist[last] - rtr_dist[2],
                               f_arcs, n_farcs, d_to_a, d_from_b)) {
                  // 1-SID Adj(r_1 -> r_2): PLR sends directly to r_1 with Adj!
                  node_t fa = isis_find_full_arc(
                      topo, &fad, post_sv.arc_blocked, rtr_path[1], rtr_path[2],
                      rtr_dist[2] - rtr_dist[1]);
                  ent.tier = (uint8_t)BPATH_ISIS_TILFA_1SID_ADJ;
                  ent.sid_count = 1u;
                  ent.sids[0].kind = (uint8_t)BPATH_ISIS_SID_ADJ;
                  ent.sids[0].target_node = rtr_path[2];
                  ent.sids[0].full_arc = fa;
                  ent.sids[0].mpls_sid =
                      (fa != NODE_MAX) ? topo->arcs[fa].adj_sid : 100000u;
                } else {
                  // Find furthest p in P(r_1, F) and earliest q > p in Q(dst, F).
                  size_t p_idx = 1u;
                  for (size_t i = last; i >= 2u; i--) {
                    if (isis_avoids_failure_uv(
                            b_nh, rtr_path[i], rtr_dist[i] - rtr_dist[1],
                            f_arcs, n_farcs, d_to_a, d_from_b)) {
                      p_idx = i;
                      break;
                    }
                  }
                  size_t q_idx = last;
                  for (size_t i = p_idx + 1u; i <= last; i++) {
                    if (isis_avoids_failure_uv(
                            rtr_path[i], dst, rtr_dist[last] - rtr_dist[i],
                            f_arcs, n_farcs, d_to_a, d_from_b)) {
                      q_idx = i;
                      break;
                    }
                  }

                  uint8_t n_sids = 0u;
                  if (p_idx > 1u) {
                    node_t rp = rtr_path[p_idx];
                    ent.sids[n_sids].kind = (uint8_t)BPATH_ISIS_SID_NODE;
                    ent.sids[n_sids].target_node = rp;
                    ent.sids[n_sids].full_arc = NODE_MAX;
                    ent.sids[n_sids].mpls_sid =
                        topo->node_sids[rp] ? topo->node_sids[rp]
                                            : (uint32_t)(16000u + rp);
                    n_sids++;
                  }

                  size_t cur_i = p_idx;
                  int used_node_q = 0;
                  while (cur_i < q_idx) {
                    // Try greedy longest P-hop from cur_i up to q_idx first!
                    size_t jump = 0u;
                    for (size_t cand_j = q_idx; cand_j > cur_i + 1u; cand_j--) {
                      if (isis_avoids_failure_uv(
                              rtr_path[cur_i], rtr_path[cand_j],
                              rtr_dist[cand_j] - rtr_dist[cur_i], f_arcs,
                              n_farcs, d_to_a, d_from_b)) {
                        jump = cand_j;
                        break;
                      }
                    }
                    if (jump > 0u) {
                      if (n_sids < BPATH_ISIS_MAX_TIGHT_SIDS) {
                        node_t rj = rtr_path[jump];
                        ent.sids[n_sids].kind = (uint8_t)BPATH_ISIS_SID_NODE;
                        ent.sids[n_sids].target_node = rj;
                        ent.sids[n_sids].full_arc = NODE_MAX;
                        ent.sids[n_sids].mpls_sid =
                            topo->node_sids[rj] ? topo->node_sids[rj]
                                                : (uint32_t)(16000u + rj);
                      }
                      n_sids++;
                      if (jump == q_idx && cur_i == p_idx && p_idx > 1u)
                        used_node_q = 1;
                      cur_i = jump;
                    } else {
                      node_t fa = isis_find_full_arc(
                          topo, &fad, post_sv.arc_blocked, rtr_path[cur_i],
                          rtr_path[cur_i + 1u],
                          rtr_dist[cur_i + 1u] - rtr_dist[cur_i]);
                      if (n_sids < BPATH_ISIS_MAX_TIGHT_SIDS) {
                        ent.sids[n_sids].kind = (uint8_t)BPATH_ISIS_SID_ADJ;
                        ent.sids[n_sids].target_node = rtr_path[cur_i + 1u];
                        ent.sids[n_sids].full_arc = fa;
                        ent.sids[n_sids].mpls_sid = (fa != NODE_MAX)
                                                        ? topo->arcs[fa].adj_sid
                                                        : 100000u;
                      }
                      n_sids++;
                      cur_i++;
                    }
                  }

                  ent.sid_count = n_sids;
                  if (n_sids == 2u) {
                    ent.tier = used_node_q
                                   ? (uint8_t)BPATH_ISIS_TILFA_2SID_P_Q
                                   : (uint8_t)BPATH_ISIS_TILFA_2SID_P_ADJ;
                  } else {
                    ent.tier = (uint8_t)BPATH_ISIS_TILFA_NSID_CHAIN;
                  }
                }
              }

              summary_out->protected_destinations++;
              if (ent.sid_count == 0u)
                summary_out->count_0sid_lfa++;
              else if (ent.sid_count == 1u)
                summary_out->count_1sid++;
              else if (ent.sid_count == 2u)
                summary_out->count_2sid++;
              else
                summary_out->count_3plus_sid++;

              if (ent.sid_count > summary_out->max_sids_required)
                summary_out->max_sids_required = ent.sid_count;
              if (ent.sid_count > plr_msd) {
                ent.msd_exceeded = 1u;
                summary_out->msd_violations++;
              }
            }
          }

          if (entries_out != NULL) {
            if (out_idx < entries_cap)
              entries_out[out_idx] = ent;
            else
              st = BPATH_ISIS_ERR_TRUNCATED;
          }
          out_idx++;
        }
      }

      for (size_t q = 0u; q < n_eps; q++) {
        free(ep_fwd[q]);
        free(ep_rev[q]);
      }
      free((void *)ep_fwd);
      free((void *)ep_rev);
      free((void *)d_to_a);
      free((void *)d_from_b);
      free(f_arcs);
      free(uniq_eps);
      isis_slice_free(&post_sv);
      if (st != BPATH_ISIS_OK && st != BPATH_ISIS_ERR_TRUNCATED)
        goto fail_tilfa;
    }
  }

  if (entries_len_out)
    *entries_len_out = out_idx;
  {
    uint32_t tot = summary_out->protected_destinations +
                   summary_out->unprotected_destinations;
    summary_out->coverage_pct =
        (tot > 0u)
            ? ((double)summary_out->protected_destinations * 100.0 / (double)tot)
            : 100.0;
  }
  summary_out->elapsed_ms = isis_now_ms() - t0;

fail_tilfa:
  free(uniq_nhs);
  free(d_post_w);
  free(pr_post);
  free(d_tmp_w);
  free(raw_path);
  free(rtr_path);
  free(rtr_dist);
  bpath_workspace_destroy(ws);
  free(base_rev.offset);
  free(base_rev.edges);
  isis_slice_free(&base_sv);
  bpath_isis_spf_result_free(&pre_spf);
  return st;
}

typedef struct {
  const bpath_isis_topology *topo;
  const bpath_isis_fad *fad;
  bpath_isis_protect_mode mode;
  bpath_isis_tilfa_summary *per_thread;
} tilfa_net_ctx;

static bpath_isis_status tilfa_net_worker(uint32_t tid, uint32_t nt,
                                          void *arg) {
  tilfa_net_ctx *c = (tilfa_net_ctx *)arg;
  size_t s = 0u, e = 0u;
  isis_split_range((size_t)c->topo->n, tid, nt, &s, &e);
  bpath_isis_tilfa_summary *acc = &c->per_thread[tid];
  memset(acc, 0, sizeof(*acc));
  for (size_t v = s; v < e; v++) {
    if ((c->topo->node_flags[v] & (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) != 0u)
      continue;
    bpath_isis_tilfa_summary one;
    bpath_isis_status st = bpath_isis_tilfa_audit(
        c->topo, (node_t)v, c->fad, c->mode, NULL, 0u, NULL, &one);
    if (st != BPATH_ISIS_OK)
      return st;
    acc->protected_destinations += one.protected_destinations;
    acc->unprotected_destinations += one.unprotected_destinations;
    acc->count_0sid_lfa += one.count_0sid_lfa;
    acc->count_1sid += one.count_1sid;
    acc->count_2sid += one.count_2sid;
    acc->count_3plus_sid += one.count_3plus_sid;
    acc->msd_violations += one.msd_violations;
    if (one.max_sids_required > acc->max_sids_required)
      acc->max_sids_required = one.max_sids_required;
  }
  return BPATH_ISIS_OK;
}

bpath_isis_status bpath_isis_tilfa_network_audit(
    const bpath_isis_topology *topo, const bpath_isis_fad *fad_in,
    bpath_isis_protect_mode mode, uint32_t num_threads,
    bpath_isis_tilfa_summary *total_summary_out) {
  if (!topo || !total_summary_out)
    return BPATH_ISIS_ERR_NULL_ARG;
  double t0 = isis_now_ms();
  memset(total_summary_out, 0, sizeof(*total_summary_out));
  bpath_isis_fad fad = fad_in ? *fad_in : bpath_isis_fad_default();
  uint32_t nt = isis_resolve_threads(num_threads, (size_t)topo->n);
  bpath_isis_tilfa_summary *sums =
      (bpath_isis_tilfa_summary *)calloc((size_t)nt, sizeof(*sums));
  if (!sums)
    return BPATH_ISIS_ERR_ALLOC;

  tilfa_net_ctx ctx = {topo, &fad, mode, sums};
  bpath_isis_status st = isis_run_pool(nt, tilfa_net_worker, &ctx);
  if (st == BPATH_ISIS_OK) {
    for (uint32_t t = 0u; t < nt; t++) {
      total_summary_out->protected_destinations +=
          sums[t].protected_destinations;
      total_summary_out->unprotected_destinations +=
          sums[t].unprotected_destinations;
      total_summary_out->count_0sid_lfa += sums[t].count_0sid_lfa;
      total_summary_out->count_1sid += sums[t].count_1sid;
      total_summary_out->count_2sid += sums[t].count_2sid;
      total_summary_out->count_3plus_sid += sums[t].count_3plus_sid;
      total_summary_out->msd_violations += sums[t].msd_violations;
      if (sums[t].max_sids_required > total_summary_out->max_sids_required)
        total_summary_out->max_sids_required = sums[t].max_sids_required;
    }
    uint32_t tot = total_summary_out->protected_destinations +
                   total_summary_out->unprotected_destinations;
    total_summary_out->coverage_pct =
        (tot > 0u)
            ? ((double)total_summary_out->protected_destinations * 100.0 /
               (double)tot)
            : 100.0;
    total_summary_out->elapsed_ms = isis_now_ms() - t0;
  }
  free(sums);
  return st;
}

// ---- Parallel N-1 / N-2 / Node / SRLG Blackout Sweep ----------------------
//
// Zero per-scenario malloc: each pthread worker allocates its own L1-resident
// local copy of the base slice CSR edges[] plus `arc_blocked[]` and `arc_load[]`
// once at thread startup, mutating O(1) blocked arcs in-place with
// BPATH_FORCE_RADIX16 across tens of thousands of failure scenarios!

typedef struct {
  uint32_t id_a;
  uint32_t id_b;
} isis_failure_pair;

typedef struct {
  const bpath_isis_topology *topo;
  const isis_slice_view *base_sv;
  const node_t *full_to_slice;
  const bpath_isis_fad *fad;
  bpath_isis_sweep_mode mode;
  const isis_failure_pair *items;
  size_t num_items;
  const isis_sorted_demand *dems;
  const isis_demand_group *groups;
  size_t num_groups;
  bpath_isis_sweep_scenario *scenarios_out;
  size_t scenarios_cap;
  bpath_isis_sweep_report *thread_reports;
} sweep_pool_ctx;

static void isis_apply_failure_item(
    const bpath_isis_topology *topo, const node_t *full_to_slice,
    bpath_isis_sweep_mode mode, isis_failure_pair item, Edge *local_edges,
    uint8_t *local_node_blk, uint8_t *local_arc_blk, node_t *dirty_full,
    size_t *n_dirty_full, node_t *dirty_nodes, size_t *n_dirty_nodes) {
  *n_dirty_full = 0u;
  *n_dirty_nodes = 0u;

  if (mode == BPATH_ISIS_SWEEP_N1_LINKS || mode == BPATH_ISIS_SWEEP_N2_LINKS) {
    uint32_t pids[2] = {item.id_a, item.id_b};
    int kmax = (mode == BPATH_ISIS_SWEEP_N2_LINKS) ? 2 : 1;
    for (int k = 0; k < kmax; k++) {
      uint32_t pid = pids[k];
      node_t a = topo->pair_arc_a[pid];
      node_t b = topo->pair_arc_b[pid];
      if (!local_arc_blk[a]) {
        local_arc_blk[a] = 1u;
        dirty_full[(*n_dirty_full)++] = a;
        if (full_to_slice[a] != NODE_MAX)
          local_edges[full_to_slice[a]].w = BPATH_ISIS_BLOCK_W;
      }
      if (b != NODE_MAX && !local_arc_blk[b]) {
        local_arc_blk[b] = 1u;
        dirty_full[(*n_dirty_full)++] = b;
        if (full_to_slice[b] != NODE_MAX)
          local_edges[full_to_slice[b]].w = BPATH_ISIS_BLOCK_W;
      }
    }
  } else if (mode == BPATH_ISIS_SWEEP_NODES) {
    node_t v = (node_t)item.id_a;
    if (!local_node_blk[v]) {
      local_node_blk[v] = 1u;
      dirty_nodes[(*n_dirty_nodes)++] = v;
    }
    for (node_t e = 0u; e < topo->full_csr.m; e++) {
      if ((topo->arcs[e].u == v || topo->arcs[e].v == v) && !local_arc_blk[e]) {
        local_arc_blk[e] = 1u;
        dirty_full[(*n_dirty_full)++] = e;
        if (full_to_slice[e] != NODE_MAX)
          local_edges[full_to_slice[e]].w = BPATH_ISIS_BLOCK_W;
      }
    }
  } else if (mode == BPATH_ISIS_SWEEP_SRLGS) {
    uint32_t srlg = item.id_a;
    for (node_t e = 0u; e < topo->full_csr.m; e++) {
      if (topo->arcs[e].srlg_id == srlg && !local_arc_blk[e]) {
        local_arc_blk[e] = 1u;
        dirty_full[(*n_dirty_full)++] = e;
        if (full_to_slice[e] != NODE_MAX)
          local_edges[full_to_slice[e]].w = BPATH_ISIS_BLOCK_W;
      }
    }
  }
}

static void isis_restore_failure_item(const isis_slice_view *base_sv,
                                      const node_t *full_to_slice,
                                      Edge *local_edges,
                                      uint8_t *local_node_blk,
                                      uint8_t *local_arc_blk,
                                      const node_t *dirty_full,
                                      size_t n_dirty_full,
                                      const node_t *dirty_nodes,
                                      size_t n_dirty_nodes) {
  for (size_t i = 0u; i < n_dirty_full; i++) {
    node_t e = dirty_full[i];
    local_arc_blk[e] = base_sv->arc_blocked[e];
    node_t se = full_to_slice[e];
    if (se != NODE_MAX)
      local_edges[se].w = base_sv->csr.edges[se].w;
  }
  for (size_t i = 0u; i < n_dirty_nodes; i++) {
    node_t v = dirty_nodes[i];
    local_node_blk[v] = base_sv->node_blocked[v];
  }
}

static bpath_isis_status sweep_pool_worker(uint32_t tid, uint32_t nt,
                                           void *arg) {
  sweep_pool_ctx *c = (sweep_pool_ctx *)arg;
  size_t s = 0u, e = 0u;
  isis_split_range(c->num_items, tid, nt, &s, &e);
  bpath_isis_sweep_report *rep = &c->thread_reports[tid];
  memset(rep, 0, sizeof(*rep));
  rep->worst_util_id_a = UINT32_MAX;
  rep->worst_util_id_b = UINT32_MAX;
  rep->worst_drop_id_a = UINT32_MAX;
  rep->worst_drop_id_b = UINT32_MAX;
  if (s >= e)
    return BPATH_ISIS_OK;

  node_t n = c->topo->n;
  node_t m_full = c->topo->full_csr.m;
  node_t m_slice = c->base_sv->csr.m;
  size_t mf_z = m_full ? (size_t)m_full : 1u;
  size_t ms_z = m_slice ? (size_t)m_slice : 1u;

  bpath_workspace *ws = bpath_workspace_create();
  isis_ecmp_scratch sc;
  memset(&sc, 0, sizeof(sc));
  Edge *local_edges = (Edge *)malloc(sizeof(Edge) * ms_z);
  uint8_t *local_node_blk = (uint8_t *)malloc(sizeof(uint8_t) * (size_t)n);
  uint8_t *local_arc_blk = (uint8_t *)malloc(sizeof(uint8_t) * mf_z);
  double *arc_load = (double *)malloc(sizeof(double) * mf_z);
  node_t *dirty_full = (node_t *)malloc(sizeof(node_t) * mf_z);
  node_t *dirty_nodes = (node_t *)malloc(sizeof(node_t) * (size_t)n);

  if (!ws || !local_edges || !local_node_blk || !local_arc_blk || !arc_load ||
      !dirty_full || !dirty_nodes ||
      isis_ecmp_scratch_init(n, m_full, &sc) != BPATH_ISIS_OK) {
    isis_ecmp_scratch_free(&sc);
    free(local_edges);
    free(local_node_blk);
    free(local_arc_blk);
    free(arc_load);
    free(dirty_full);
    free(dirty_nodes);
    if (ws)
      bpath_workspace_destroy(ws);
    return BPATH_ISIS_ERR_ALLOC;
  }

  if (m_slice > 0u)
    memcpy(local_edges, c->base_sv->csr.edges, sizeof(Edge) * (size_t)m_slice);
  memcpy(local_node_blk, c->base_sv->node_blocked, (size_t)n);
  if (m_full > 0u)
    memcpy(local_arc_blk, c->base_sv->arc_blocked, (size_t)m_full);

  CSRGraph local_csr = c->base_sv->csr;
  local_csr.edges = local_edges;

  bpath_isis_status st = BPATH_ISIS_OK;
  for (size_t idx = s; idx < e; idx++) {
    isis_failure_pair item = c->items[idx];
    size_t n_df = 0u, n_dn = 0u;
    isis_apply_failure_item(c->topo, c->full_to_slice, c->mode, item,
                            local_edges, local_node_blk, local_arc_blk,
                            dirty_full, &n_df, dirty_nodes, &n_dn);

    if (m_full > 0u)
      memset(arc_load, 0, sizeof(double) * (size_t)m_full);
    double deliv = 0.0;
    double drop = 0.0;
    uint32_t unr = 0u;

    for (size_t gi = 0u; gi < c->num_groups; gi++) {
      st = isis_route_root_group(
          ws, c->topo, &local_csr, local_node_blk, local_arc_blk, NULL, c->fad,
          (uint32_t)BPATH_FORCE_RADIX16, c->groups[gi].root,
          c->dems + c->groups[gi].offset, c->groups[gi].len, &sc, arc_load,
          &deliv, &drop, &unr);
      if (st != BPATH_ISIS_OK)
        break;
    }

    bpath_isis_traffic_summary sum;
    isis_summarize_loads(c->topo, local_arc_blk, arc_load, deliv, drop, unr,
                         0.0, &sum);

    isis_restore_failure_item(c->base_sv, c->full_to_slice, local_edges,
                              local_node_blk, local_arc_blk, dirty_full, n_df,
                              dirty_nodes, n_dn);
    if (st != BPATH_ISIS_OK)
      break;

    rep->scenarios_evaluated++;
    if (sum.congested_arcs > 0u)
      rep->scenarios_with_congestion++;
    if (sum.dropped_mbps > 1.0e-9)
      rep->scenarios_with_drops++;
    if (sum.max_utilization_pct > rep->worst_utilization_pct ||
        rep->worst_util_id_a == UINT32_MAX) {
      rep->worst_utilization_pct = sum.max_utilization_pct;
      rep->worst_util_id_a = item.id_a;
      rep->worst_util_id_b = item.id_b;
    }
    if (sum.dropped_mbps > rep->max_dropped_mbps ||
        (sum.dropped_mbps > 0.0 && rep->worst_drop_id_a == UINT32_MAX)) {
      rep->max_dropped_mbps = sum.dropped_mbps;
      rep->worst_drop_id_a = item.id_a;
      rep->worst_drop_id_b = item.id_b;
    }

    if (c->scenarios_out != NULL && idx < c->scenarios_cap) {
      c->scenarios_out[idx].id_a = item.id_a;
      c->scenarios_out[idx].id_b = item.id_b;
      c->scenarios_out[idx].max_utilization_pct = sum.max_utilization_pct;
      c->scenarios_out[idx].dropped_mbps = sum.dropped_mbps;
      c->scenarios_out[idx].congested_arcs = sum.congested_arcs;
      c->scenarios_out[idx].unreachable_demands = sum.unreachable_demands;
    }
  }

  isis_ecmp_scratch_free(&sc);
  free(local_edges);
  free(local_node_blk);
  free(local_arc_blk);
  free(arc_load);
  free(dirty_full);
  free(dirty_nodes);
  bpath_workspace_destroy(ws);
  return st;
}

bpath_isis_status bpath_isis_failure_sweep(
    const bpath_isis_topology *topo, const bpath_isis_fad *fad_in,
    bpath_isis_sweep_mode mode, const bpath_isis_demand *demands,
    size_t num_demands, uint32_t num_threads,
    bpath_isis_sweep_scenario *scenarios_out, size_t scenarios_cap,
    bpath_isis_sweep_report *report_out) {
  if (!topo || !report_out || (num_demands > 0u && !demands))
    return BPATH_ISIS_ERR_NULL_ARG;

  double t0 = isis_now_ms();
  memset(report_out, 0, sizeof(*report_out));
  report_out->worst_util_id_a = UINT32_MAX;
  report_out->worst_util_id_b = UINT32_MAX;
  report_out->worst_drop_id_a = UINT32_MAX;
  report_out->worst_drop_id_b = UINT32_MAX;

  size_t n_items = 0u;
  uint32_t P = topo->num_bidir_pairs;
  if (mode == BPATH_ISIS_SWEEP_N1_LINKS) {
    n_items = (size_t)P;
  } else if (mode == BPATH_ISIS_SWEEP_N2_LINKS) {
    n_items = (P >= 2u) ? (((size_t)P * ((size_t)P - 1u)) / 2u) : 0u;
  } else if (mode == BPATH_ISIS_SWEEP_NODES) {
    for (node_t v = 0u; v < topo->n; v++)
      if ((topo->node_flags[v] & (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) == 0u)
        n_items++;
  } else if (mode == BPATH_ISIS_SWEEP_SRLGS) {
    n_items = (size_t)topo->num_srlgs;
  } else {
    return BPATH_ISIS_ERR_BAD_OPT;
  }

  if (n_items == 0u) {
    report_out->elapsed_ms = isis_now_ms() - t0;
    return BPATH_ISIS_OK;
  }

  isis_failure_pair *items =
      (isis_failure_pair *)malloc(sizeof(*items) * n_items);
  if (!items)
    return BPATH_ISIS_ERR_ALLOC;

  size_t pos = 0u;
  if (mode == BPATH_ISIS_SWEEP_N1_LINKS) {
    for (uint32_t p = 0u; p < P; p++)
      items[pos++] = (isis_failure_pair){p, UINT32_MAX};
  } else if (mode == BPATH_ISIS_SWEEP_N2_LINKS) {
    for (uint32_t p1 = 0u; p1 < P; p1++)
      for (uint32_t p2 = p1 + 1u; p2 < P; p2++)
        items[pos++] = (isis_failure_pair){p1, p2};
  } else if (mode == BPATH_ISIS_SWEEP_NODES) {
    for (node_t v = 0u; v < topo->n; v++)
      if ((topo->node_flags[v] & (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) == 0u)
        items[pos++] = (isis_failure_pair){(uint32_t)v, UINT32_MAX};
  } else {
    for (uint32_t s = 0u; s < topo->num_srlgs; s++)
      items[pos++] = (isis_failure_pair){topo->srlg_values[s], UINT32_MAX};
  }

  isis_sorted_demand *sd = NULL;
  isis_demand_group *groups = NULL;
  size_t n_groups = 0u;
  if (num_demands > 0u) {
    sd = (isis_sorted_demand *)malloc(sizeof(*sd) * num_demands);
    groups = (isis_demand_group *)malloc(sizeof(*groups) * num_demands);
    if (!sd || !groups) {
      free(items);
      free(sd);
      free(groups);
      return BPATH_ISIS_ERR_ALLOC;
    }
    for (size_t i = 0u; i < num_demands; i++) {
      if (demands[i].src >= topo->n || demands[i].dst >= topo->n) {
        free(items);
        free(sd);
        free(groups);
        return BPATH_ISIS_ERR_BAD_NODE;
      }
      sd[i].src = demands[i].src;
      sd[i].dst = demands[i].dst;
      sd[i].mbps = demands[i].mbps;
    }
    qsort(sd, num_demands, sizeof(*sd), cmp_demand_by_src);
    for (size_t i = 0u; i < num_demands;) {
      size_t j = i + 1u;
      while (j < num_demands && sd[j].src == sd[i].src)
        j++;
      groups[n_groups].root = sd[i].src;
      groups[n_groups].offset = i;
      groups[n_groups].len = j - i;
      n_groups++;
      i = j;
    }
  }

  bpath_isis_fad fad = fad_in ? *fad_in : bpath_isis_fad_default();
  isis_slice_view base_sv;
  bpath_isis_status st = isis_build_slice(topo, &fad, NULL, &base_sv);
  if (st != BPATH_ISIS_OK) {
    free(items);
    free(sd);
    free(groups);
    return st;
  }

  node_t m_full = topo->full_csr.m;
  node_t *full_to_slice =
      (node_t *)malloc(sizeof(node_t) * (m_full ? (size_t)m_full : 1u));
  if (!full_to_slice) {
    isis_slice_free(&base_sv);
    free(items);
    free(sd);
    free(groups);
    return BPATH_ISIS_ERR_ALLOC;
  }
  for (node_t e = 0u; e < m_full; e++)
    full_to_slice[e] = NODE_MAX;
  for (node_t se = 0u; se < base_sv.csr.m; se++)
    full_to_slice[base_sv.slice_to_full[se]] = se;

  uint32_t nt = isis_resolve_threads(num_threads, n_items);
  bpath_isis_sweep_report *treps =
      (bpath_isis_sweep_report *)calloc((size_t)nt, sizeof(*treps));
  if (!treps) {
    free(full_to_slice);
    isis_slice_free(&base_sv);
    free(items);
    free(sd);
    free(groups);
    return BPATH_ISIS_ERR_ALLOC;
  }

  sweep_pool_ctx pctx = {topo,      &base_sv,       full_to_slice, &fad,
                         mode,      items,          n_items,       sd,
                         groups,    n_groups,       scenarios_out, scenarios_cap,
                         treps};
  st = isis_run_pool(nt, sweep_pool_worker, &pctx);
  if (st == BPATH_ISIS_OK) {
    for (uint32_t t = 0u; t < nt; t++) {
      const bpath_isis_sweep_report *r = &treps[t];
      report_out->scenarios_evaluated += r->scenarios_evaluated;
      report_out->scenarios_with_congestion += r->scenarios_with_congestion;
      report_out->scenarios_with_drops += r->scenarios_with_drops;
      if (r->worst_util_id_a != UINT32_MAX &&
          (report_out->worst_util_id_a == UINT32_MAX ||
           r->worst_utilization_pct > report_out->worst_utilization_pct)) {
        report_out->worst_utilization_pct = r->worst_utilization_pct;
        report_out->worst_util_id_a = r->worst_util_id_a;
        report_out->worst_util_id_b = r->worst_util_id_b;
      }
      if (r->worst_drop_id_a != UINT32_MAX &&
          (report_out->worst_drop_id_a == UINT32_MAX ||
           r->max_dropped_mbps > report_out->max_dropped_mbps)) {
        report_out->max_dropped_mbps = r->max_dropped_mbps;
        report_out->worst_drop_id_a = r->worst_drop_id_a;
        report_out->worst_drop_id_b = r->worst_drop_id_b;
      }
    }
    report_out->elapsed_ms = isis_now_ms() - t0;
  }

  free(treps);
  free(full_to_slice);
  isis_slice_free(&base_sv);
  free(items);
  free(sd);
  free(groups);
  return st;
}

// ---- Inverse-SPF / Fortz-Thorup Metric Optimizer --------------------------

static bpath_isis_status isis_eval_pair_metrics(
    bpath_workspace *ws, const bpath_isis_topology *topo,
    const uint32_t *pair_metrics, const isis_sorted_demand *sd,
    const isis_demand_group *groups, size_t n_groups, int include_n1,
    uint32_t n_threads, Edge *mut_edges, isis_ecmp_scratch *sc,
    double *arc_load, double *cost_out, double *max_util_out) {
  node_t m_tr = topo->igp_csr.m;
  node_t m_full = topo->full_csr.m;
  for (node_t e = 0u; e < m_full; e++) {
    node_t te = topo->full_to_transit[e];
    if (te != NODE_MAX)
      mut_edges[te].w = (weight_t)pair_metrics[topo->arcs[e].bidir_pair_id];
  }
  CSRGraph mut_csr = topo->igp_csr;
  mut_csr.edges = mut_edges;

  bpath_isis_fad fad = bpath_isis_fad_default();
  if (m_full > 0u)
    memset(arc_load, 0, sizeof(double) * (size_t)m_full);
  double deliv = 0.0, drop = 0.0;
  uint32_t unr = 0u;
  for (size_t gi = 0u; gi < n_groups; gi++) {
    bpath_isis_status st = isis_route_root_group(
        ws, topo, &mut_csr, NULL, NULL, pair_metrics, &fad,
        (uint32_t)BPATH_FORCE_RADIX16, groups[gi].root, sd + groups[gi].offset,
        groups[gi].len, sc, arc_load, &deliv, &drop, &unr);
    if (st != BPATH_ISIS_OK)
      return st;
  }
  bpath_isis_traffic_summary sum;
  isis_summarize_loads(topo, NULL, arc_load, deliv, drop, unr, 0.0, &sum);
  double score = sum.fortz_thorup_cost;
  double max_u = sum.max_utilization_pct;

  if (include_n1 && topo->num_bidir_pairs > 1u && m_full > 0u) {
    // Build temporary modified topology clone of igp_metric for N-1 evaluation
    bpath_isis_topology mod = *topo;
    bpath_isis_arc_meta *mod_arcs =
        (bpath_isis_arc_meta *)malloc(sizeof(*mod_arcs) * (size_t)m_full);
    if (!mod_arcs)
      return BPATH_ISIS_ERR_ALLOC;
    memcpy(mod_arcs, topo->arcs, sizeof(*mod_arcs) * (size_t)m_full);
    for (node_t e = 0u; e < m_full; e++)
      mod_arcs[e].igp_metric = pair_metrics[mod_arcs[e].bidir_pair_id];
    mod.arcs = mod_arcs;
    mod.igp_csr.edges = mut_edges;
    (void)m_tr;

    bpath_isis_demand *raw_d =
        (bpath_isis_demand *)malloc(sizeof(*raw_d) * (n_groups ? 1u : 1u));
    free(raw_d);

    // Evaluate worst-case N-1 util over single-thread scratch directly
    uint8_t *blk = (uint8_t *)calloc((size_t)m_full, sizeof(uint8_t));
    if (!blk) {
      free(mod_arcs);
      return BPATH_ISIS_ERR_ALLOC;
    }
    double worst_n1_ft = 0.0;
    (void)n_threads;
    for (uint32_t p = 0u; p < topo->num_bidir_pairs; p++) {
      node_t a = topo->pair_arc_a[p];
      node_t b = topo->pair_arc_b[p];
      // Do not penalize pseudonode internal links as physical fiber cuts
      if ((topo->node_flags[topo->arcs[a].u] &
           (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) != 0u ||
          (topo->node_flags[topo->arcs[a].v] &
           (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) != 0u)
        continue;
      blk[a] = 1u;
      if (topo->full_to_transit[a] != NODE_MAX)
        mut_edges[topo->full_to_transit[a]].w = BPATH_ISIS_BLOCK_W;
      if (b != NODE_MAX) {
        blk[b] = 1u;
        if (topo->full_to_transit[b] != NODE_MAX)
          mut_edges[topo->full_to_transit[b]].w = BPATH_ISIS_BLOCK_W;
      }

      memset(arc_load, 0, sizeof(double) * (size_t)m_full);
      double dl = 0.0, dr = 0.0;
      uint32_t ur = 0u;
      for (size_t gi = 0u; gi < n_groups; gi++) {
        (void)isis_route_root_group(
            ws, &mod, &mut_csr, NULL, blk, pair_metrics, &fad,
            (uint32_t)BPATH_FORCE_RADIX16, groups[gi].root,
            sd + groups[gi].offset, groups[gi].len, sc, arc_load, &dl, &dr,
            &ur);
      }
      bpath_isis_traffic_summary s1;
      isis_summarize_loads(&mod, blk, arc_load, dl, dr, ur, 0.0, &s1);
      if (s1.fortz_thorup_cost > worst_n1_ft)
        worst_n1_ft = s1.fortz_thorup_cost;

      blk[a] = 0u;
      if (topo->full_to_transit[a] != NODE_MAX)
        mut_edges[topo->full_to_transit[a]].w = (weight_t)pair_metrics[p];
      if (b != NODE_MAX) {
        blk[b] = 0u;
        if (topo->full_to_transit[b] != NODE_MAX)
          mut_edges[topo->full_to_transit[b]].w = (weight_t)pair_metrics[p];
      }
    }
    free(blk);
    free(mod_arcs);
    score += 0.5 * worst_n1_ft;
  }

  *cost_out = score;
  *max_util_out = max_u;
  return BPATH_ISIS_OK;
}

bpath_isis_status bpath_isis_optimize_metrics(
    const bpath_isis_topology *topo, const bpath_isis_demand *demands,
    size_t num_demands, const bpath_isis_opt_config *cfg_in,
    uint32_t *best_pair_metrics_out, bpath_isis_opt_result *res_out) {
  if (!topo || !best_pair_metrics_out || !res_out ||
      (num_demands > 0u && !demands))
    return BPATH_ISIS_ERR_NULL_ARG;

  bpath_isis_opt_config cfg =
      cfg_in ? *cfg_in : bpath_isis_opt_config_default();
  if (cfg.min_metric == 0u || cfg.min_metric > cfg.max_metric ||
      cfg.max_metric > BPATH_ISIS_MAX_LINK_METRIC)
    return BPATH_ISIS_ERR_BAD_OPT;

  double t0 = isis_now_ms();
  memset(res_out, 0, sizeof(*res_out));
  uint32_t P = topo->num_bidir_pairs;
  if (P == 0u || num_demands == 0u) {
    res_out->elapsed_ms = isis_now_ms() - t0;
    return BPATH_ISIS_OK;
  }

  isis_sorted_demand *sd =
      (isis_sorted_demand *)malloc(sizeof(*sd) * num_demands);
  isis_demand_group *groups =
      (isis_demand_group *)malloc(sizeof(*groups) * num_demands);
  uint32_t *cur_w = (uint32_t *)malloc(sizeof(uint32_t) * (size_t)P);
  Edge *mut_edges = (Edge *)malloc(
      sizeof(Edge) * (topo->igp_csr.m ? (size_t)topo->igp_csr.m : 1u));
  double *arc_load = (double *)malloc(
      sizeof(double) * (topo->full_csr.m ? (size_t)topo->full_csr.m : 1u));
  bpath_workspace *ws = bpath_workspace_create();
  isis_ecmp_scratch sc;
  memset(&sc, 0, sizeof(sc));
  if (!sd || !groups || !cur_w || !mut_edges || !arc_load || !ws ||
      isis_ecmp_scratch_init(topo->n, topo->full_csr.m, &sc) != BPATH_ISIS_OK) {
    isis_ecmp_scratch_free(&sc);
    free(sd);
    free(groups);
    free(cur_w);
    free(mut_edges);
    free(arc_load);
    if (ws)
      bpath_workspace_destroy(ws);
    return BPATH_ISIS_ERR_ALLOC;
  }

  for (size_t i = 0u; i < num_demands; i++) {
    if (demands[i].src >= topo->n || demands[i].dst >= topo->n) {
      isis_ecmp_scratch_free(&sc);
      free(sd);
      free(groups);
      free(cur_w);
      free(mut_edges);
      free(arc_load);
      bpath_workspace_destroy(ws);
      return BPATH_ISIS_ERR_BAD_NODE;
    }
    sd[i].src = demands[i].src;
    sd[i].dst = demands[i].dst;
    sd[i].mbps = demands[i].mbps;
  }
  qsort(sd, num_demands, sizeof(*sd), cmp_demand_by_src);
  size_t n_groups = 0u;
  for (size_t i = 0u; i < num_demands;) {
    size_t j = i + 1u;
    while (j < num_demands && sd[j].src == sd[i].src)
      j++;
    groups[n_groups].root = sd[i].src;
    groups[n_groups].offset = i;
    groups[n_groups].len = j - i;
    n_groups++;
    i = j;
  }

  if (topo->igp_csr.m > 0u)
    memcpy(mut_edges, topo->igp_csr.edges,
           sizeof(Edge) * (size_t)topo->igp_csr.m);
  for (uint32_t p = 0u; p < P; p++) {
    cur_w[p] = topo->arcs[topo->pair_arc_a[p]].igp_metric;
    best_pair_metrics_out[p] = cur_w[p];
  }

  double init_cost = 0.0, init_util = 0.0;
  bpath_isis_status st = isis_eval_pair_metrics(
      ws, topo, cur_w, sd, groups, n_groups, cfg.include_n1_penalty,
      cfg.num_threads, mut_edges, &sc, arc_load, &init_cost, &init_util);
  if (st != BPATH_ISIS_OK)
    goto cleanup_opt;

  res_out->initial_cost = init_cost;
  res_out->optimized_cost = init_cost;
  res_out->initial_max_util_pct = init_util;
  res_out->optimized_max_util_pct = init_util;

  {
    double cur_cost = init_cost;
    double best_cost = init_cost;
    uint64_t rng = cfg.seed ? cfg.seed : 0x1515B9A7ULL;
    uint32_t span = cfg.max_metric - cfg.min_metric + 1u;
    double temp0 = (init_cost > 1.0) ? (init_cost * 0.02) : 1.0;

    for (uint32_t it = 0u; it < cfg.iterations; it++) {
      // Bias 50% of moves toward most utilized physical pair, 50% uniform random
      uint32_t pick = (uint32_t)(isis_splitmix64(&rng) % (uint64_t)P);
      if ((it & 1u) == 0u) {
        double max_u = -1.0;
        for (node_t e = 0u; e < topo->full_csr.m; e++) {
          if ((topo->node_flags[topo->arcs[e].u] &
               (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) != 0u ||
              (topo->node_flags[topo->arcs[e].v] &
               (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) != 0u)
            continue;
          double u = arc_load[e] / topo->arcs[e].capacity_mbps;
          if (u > max_u) {
            max_u = u;
            pick = topo->arcs[e].bidir_pair_id;
          }
        }
      }

      // Skip LAN pseudonode 0-metric pair mutations
      node_t pa = topo->pair_arc_a[pick];
      if ((topo->node_flags[topo->arcs[pa].u] &
           (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) != 0u ||
          (topo->node_flags[topo->arcs[pa].v] &
           (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) != 0u)
        continue;

      uint32_t old_m = cur_w[pick];
      uint32_t cand_m;
      uint64_t r = isis_splitmix64(&rng);
      if ((r & 3ULL) != 0ULL) {
        // Multiplicative congestion relief / perturbation around old_m
        int delta = (int)(r % 41ULL) - 15; // slight upward bias to relieve hot link
        int64_t prop = (int64_t)old_m + ((int64_t)old_m * delta) / 20 + delta;
        if (prop < (int64_t)cfg.min_metric)
          prop = (int64_t)cfg.min_metric;
        if (prop > (int64_t)cfg.max_metric)
          prop = (int64_t)cfg.max_metric;
        cand_m = (uint32_t)prop;
      } else {
        cand_m = cfg.min_metric + (uint32_t)((r >> 8) % (uint64_t)span);
      }
      if (cand_m == old_m)
        continue;

      cur_w[pick] = cand_m;
      double new_cost = 0.0, new_util = 0.0;
      st = isis_eval_pair_metrics(ws, topo, cur_w, sd, groups, n_groups,
                                  cfg.include_n1_penalty, cfg.num_threads,
                                  mut_edges, &sc, arc_load, &new_cost,
                                  &new_util);
      if (st != BPATH_ISIS_OK)
        goto cleanup_opt;

      double frac = 1.0 - ((double)it / (double)(cfg.iterations + 1u));
      double temp = temp0 * frac * frac;
      int accept = 0;
      if (new_cost <= cur_cost) {
        accept = 1;
      } else if (temp > 1.0e-9) {
        double prob = exp(-(new_cost - cur_cost) / temp);
        double u01 =
            (double)(isis_splitmix64(&rng) >> 11) * (1.0 / 9007199254740992.0);
        if (u01 < prob)
          accept = 1;
      }

      if (accept) {
        cur_cost = new_cost;
        res_out->accepted_moves++;
        if (new_cost < best_cost) {
          best_cost = new_cost;
          res_out->optimized_cost = new_cost;
          res_out->optimized_max_util_pct = new_util;
          memcpy(best_pair_metrics_out, cur_w, sizeof(uint32_t) * (size_t)P);
        }
      } else {
        cur_w[pick] = old_m;
      }
    }
  }

  res_out->elapsed_ms = isis_now_ms() - t0;

cleanup_opt:
  isis_ecmp_scratch_free(&sc);
  free(sd);
  free(groups);
  free(cur_w);
  free(mut_edges);
  free(arc_load);
  bpath_workspace_destroy(ws);
  return st;
}
