// bpath_isis_cli.c -- Standalone C99 CLI for bpath-isis (SPF/ECMP, Flex-Algo,
// TI-LFA audit, and N-1 / N-2 resilience sweeps over TSV/edge-list topologies).

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "bpath_isis.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Simple edge-list file format for standalone C99 CLI inspection:
//   # comment
//   NODE <sysid> <hostname> [flags_hex] [node_sid] [node_msd] [srv6_locator]
//   LINK <src_sysid> <dst_sysid> <igp_metric> [delay_us] [cap_mbps] [aff_hex] [srlg] [adj_sid]
//   DEMAND <src_name_or_sysid> <dst_name_or_sysid> <mbps>

typedef struct {
  bpath_isis_raw_node *nodes;
  char **host_bufs;
  char **loc_bufs;
  size_t n_nodes;
  size_t cap_nodes;
  bpath_isis_raw_link *links;
  size_t n_links;
  size_t cap_links;
  char **dem_src;
  char **dem_dst;
  double *dem_mbps;
  size_t n_dems;
  size_t cap_dems;
} cli_spec;

static char *cli_dup(const char *s) {
  size_t n = strlen(s);
  char *p = (char *)malloc(n + 1u);
  if (p)
    memcpy(p, s, n + 1u);
  return p;
}

static void *cli_xrealloc(void *ptr, size_t bytes) {
  void *np = realloc(ptr, bytes ? bytes : 1u);
  if (!np) {
    fprintf(stderr, "error: out of memory\n");
    exit(1);
  }
  return np;
}

static void cli_spec_free(cli_spec *sp) {
  for (size_t i = 0u; i < sp->n_nodes; i++) {
    free(sp->host_bufs[i]);
    free(sp->loc_bufs[i]);
  }
  free(sp->nodes);
  free((void *)sp->host_bufs);
  free((void *)sp->loc_bufs);
  free(sp->links);
  for (size_t i = 0u; i < sp->n_dems; i++) {
    free(sp->dem_src[i]);
    free(sp->dem_dst[i]);
  }
  free((void *)sp->dem_src);
  free((void *)sp->dem_dst);
  free(sp->dem_mbps);
  memset(sp, 0, sizeof(*sp));
}

static int cli_load_spec(const char *path, cli_spec *sp) {
  memset(sp, 0, sizeof(*sp));
  FILE *fp = fopen(path, "r");
  if (!fp) {
    fprintf(stderr, "error: cannot open '%s'\n", path);
    return 0;
  }
  char line[1024];
  unsigned long lineno = 0ul;
  while (fgets(line, (int)sizeof(line), fp) != NULL) {
    lineno++;
    char *p = line;
    while (*p == ' ' || *p == '\t')
      p++;
    if (*p == '\0' || *p == '\n' || *p == '\r' || *p == '#')
      continue;

    char kind[32];
    if (sscanf(p, "%31s", kind) != 1)
      continue;

    if (strcmp(kind, "NODE") == 0) {
      char sys_s[64], host_s[128], loc_s[128];
      unsigned int fl = 2u, nsid = 0u, msd = 16u;
      loc_s[0] = '\0';
      int got = sscanf(p, "%*s %63s %127s %x %u %u %127s", sys_s, host_s, &fl,
                       &nsid, &msd, loc_s);
      if (got < 2) {
        fprintf(stderr, "error: malformed NODE at line %lu\n", lineno);
        fclose(fp);
        cli_spec_free(sp);
        return 0;
      }
      bpath_isis_node_id nid = 0ULL;
      if (bpath_isis_parse_node_id(sys_s, &nid) != BPATH_ISIS_OK) {
        fprintf(stderr, "error: bad System-ID '%s' at line %lu\n", sys_s,
                lineno);
        fclose(fp);
        cli_spec_free(sp);
        return 0;
      }
      if (sp->n_nodes == sp->cap_nodes) {
        size_t nc = sp->cap_nodes ? sp->cap_nodes * 2u : 32u;
        sp->nodes = (bpath_isis_raw_node *)cli_xrealloc(
            sp->nodes, sizeof(*sp->nodes) * nc);
        sp->host_bufs =
            (char **)cli_xrealloc((void *)sp->host_bufs, sizeof(char *) * nc);
        sp->loc_bufs =
            (char **)cli_xrealloc((void *)sp->loc_bufs, sizeof(char *) * nc);
        sp->cap_nodes = nc;
      }
      size_t idx = sp->n_nodes++;
      sp->host_bufs[idx] = cli_dup(host_s);
      sp->loc_bufs[idx] = (got >= 6 && loc_s[0] != '\0') ? cli_dup(loc_s) : NULL;
      memset(&sp->nodes[idx], 0, sizeof(sp->nodes[idx]));
      sp->nodes[idx].id = nid;
      sp->nodes[idx].hostname = sp->host_bufs[idx];
      sp->nodes[idx].srv6_locator = sp->loc_bufs[idx];
      sp->nodes[idx].flags = (uint32_t)fl;
      sp->nodes[idx].node_sid = (uint32_t)nsid;
      sp->nodes[idx].node_msd = (uint8_t)msd;
    } else if (strcmp(kind, "LINK") == 0) {
      char su[64], sv[64];
      unsigned int igp = 10u, dly = 0u, srlg = 0u, asid = 0u;
      unsigned long long aff = 0ULL;
      double cap = 10000.0;
      int got = sscanf(p, "%*s %63s %63s %u %u %lf %llx %u %u", su, sv, &igp,
                       &dly, &cap, &aff, &srlg, &asid);
      if (got < 3) {
        fprintf(stderr, "error: malformed LINK at line %lu\n", lineno);
        fclose(fp);
        cli_spec_free(sp);
        return 0;
      }
      bpath_isis_node_id u = 0ULL, v = 0ULL;
      if (bpath_isis_parse_node_id(su, &u) != BPATH_ISIS_OK ||
          bpath_isis_parse_node_id(sv, &v) != BPATH_ISIS_OK) {
        fprintf(stderr, "error: bad LINK System-ID at line %lu\n", lineno);
        fclose(fp);
        cli_spec_free(sp);
        return 0;
      }
      if (sp->n_links == sp->cap_links) {
        size_t nc = sp->cap_links ? sp->cap_links * 2u : 64u;
        sp->links = (bpath_isis_raw_link *)cli_xrealloc(
            sp->links, sizeof(*sp->links) * nc);
        sp->cap_links = nc;
      }
      size_t idx = sp->n_links++;
      memset(&sp->links[idx], 0, sizeof(sp->links[idx]));
      sp->links[idx].src = u;
      sp->links[idx].dst = v;
      sp->links[idx].igp_metric = (uint32_t)igp;
      sp->links[idx].delay_us = (uint32_t)dly;
      sp->links[idx].capacity_mbps = cap;
      sp->links[idx].affinity_mask = (uint64_t)aff;
      sp->links[idx].srlg_id = (uint32_t)srlg;
      sp->links[idx].adj_sid = (uint32_t)asid;
      sp->links[idx].level = (uint8_t)BPATH_ISIS_LEVEL_2;
    } else if (strcmp(kind, "DEMAND") == 0) {
      char su[128], sv[128];
      double mbps = 0.0;
      if (sscanf(p, "%*s %127s %127s %lf", su, sv, &mbps) != 3) {
        fprintf(stderr, "error: malformed DEMAND at line %lu\n", lineno);
        fclose(fp);
        cli_spec_free(sp);
        return 0;
      }
      if (sp->n_dems == sp->cap_dems) {
        size_t nc = sp->cap_dems ? sp->cap_dems * 2u : 64u;
        sp->dem_src =
            (char **)cli_xrealloc((void *)sp->dem_src, sizeof(char *) * nc);
        sp->dem_dst =
            (char **)cli_xrealloc((void *)sp->dem_dst, sizeof(char *) * nc);
        sp->dem_mbps =
            (double *)cli_xrealloc(sp->dem_mbps, sizeof(double) * nc);
        sp->cap_dems = nc;
      }
      size_t idx = sp->n_dems++;
      sp->dem_src[idx] = cli_dup(su);
      sp->dem_dst[idx] = cli_dup(sv);
      sp->dem_mbps[idx] = mbps;
    }
  }
  fclose(fp);
  return 1;
}

static void print_usage(const char *prog) {
  printf("bpath-isis v0.1.0 (runtime SIMD kernel: %s)\n",
         bpath_isis_detected_kernel_str());
  printf("Usage:\n");
  printf("  %s info                              Show SIMD tier & version\n",
         prog);
  printf("  %s spf <topo.txt> <root> [delay]     Run ECMP SPF / Flex-Algo\n",
         prog);
  printf("  %s tilfa <topo.txt> <plr> [link|node|srlg]\n", prog);
  printf("  %s sweep <topo.txt> [n1|n2|node|srlg] [threads]\n", prog);
}

int main(int argc, char **argv) {
  if (argc < 2) {
    print_usage(argv[0]);
    return 1;
  }
  if (strcmp(argv[1], "info") == 0 || strcmp(argv[1], "--version") == 0) {
    printf("bpath-isis 0.1.0 (kernel=%s)\n", bpath_isis_detected_kernel_str());
    return 0;
  }
  if (argc < 3) {
    print_usage(argv[0]);
    return 1;
  }

  cli_spec sp;
  if (!cli_load_spec(argv[2], &sp))
    return 1;

  bpath_isis_topology topo;
  bpath_isis_status st = bpath_isis_compile_topology(
      sp.nodes, sp.n_nodes, sp.links, sp.n_links, NULL, &topo);
  if (st != BPATH_ISIS_OK) {
    fprintf(stderr, "compile failed: %s\n", bpath_isis_status_str(st));
    cli_spec_free(&sp);
    return 1;
  }

  int rc = 0;
  if (strcmp(argv[1], "spf") == 0) {
    if (argc < 4) {
      fprintf(stderr, "error: spf requires <root>\n");
      rc = 1;
    } else {
      node_t root = bpath_isis_find_node(&topo, argv[3]);
      if (root == NODE_MAX) {
        fprintf(stderr, "error: unknown router '%s'\n", argv[3]);
        rc = 1;
      } else {
        bpath_isis_fad fad = bpath_isis_fad_default();
        if (argc >= 5 && strcmp(argv[4], "delay") == 0) {
          fad.algo_id = 128u;
          fad.metric_type = (uint8_t)BPATH_ISIS_METRIC_DELAY_US;
        }
        bpath_isis_spf_result res;
        (void)bpath_isis_spf_result_alloc(topo.n, &res);
        st = bpath_isis_spf_ecmp(&topo, root, &fad, NULL, &res);
        if (st != BPATH_ISIS_OK) {
          fprintf(stderr, "spf error: %s\n", bpath_isis_status_str(st));
          rc = 1;
        } else {
          printf("SPF root=%s settled=%u exec=%s elapsed=%.3f ms\n", argv[3],
                 (unsigned)res.settled_routers,
                 bpath_executor_str(res.executor_used), res.elapsed_ms);
          for (node_t v = 0u; v < topo.n; v++) {
            if ((topo.node_flags[v] & (uint32_t)BPATH_ISIS_NODE_PSEUDONODE) !=
                0u)
              continue;
            char idbuf[24];
            (void)bpath_isis_format_node_id(topo.node_ids[v], idbuf,
                                            sizeof(idbuf));
            const char *nm = topo.hostnames[v] ? topo.hostnames[v] : idbuf;
            if (res.dist[v] == BPATH_ISIS_UNREACHABLE) {
              printf("  %-18s UNREACHABLE\n", nm);
            } else {
              const char *nh_nm = "-";
              char nhbuf[24];
              if (res.first_nh[v] != NODE_MAX) {
                (void)bpath_isis_format_node_id(topo.node_ids[res.first_nh[v]],
                                                nhbuf, sizeof(nhbuf));
                nh_nm = topo.hostnames[res.first_nh[v]]
                            ? topo.hostnames[res.first_nh[v]]
                            : nhbuf;
              }
              printf("  %-18s cost=%-8u ecmp=%u first_nh=%s\n", nm, res.dist[v],
                     (unsigned)res.ecmp_ways[v], nh_nm);
            }
          }
        }
        bpath_isis_spf_result_free(&res);
      }
    }
  } else if (strcmp(argv[1], "tilfa") == 0) {
    if (argc < 4) {
      fprintf(stderr, "error: tilfa requires <plr>\n");
      rc = 1;
    } else {
      node_t plr = bpath_isis_find_node(&topo, argv[3]);
      bpath_isis_protect_mode mode = BPATH_ISIS_PROTECT_NODE;
      if (argc >= 5) {
        if (strcmp(argv[4], "link") == 0)
          mode = BPATH_ISIS_PROTECT_LINK;
        else if (strcmp(argv[4], "srlg") == 0)
          mode = BPATH_ISIS_PROTECT_SRLG;
      }
      if (plr == NODE_MAX) {
        fprintf(stderr, "error: unknown PLR '%s'\n", argv[3]);
        rc = 1;
      } else {
        bpath_isis_tilfa_entry *ents = (bpath_isis_tilfa_entry *)calloc(
            (size_t)topo.n, sizeof(*ents));
        size_t n_ents = 0u;
        bpath_isis_tilfa_summary sum;
        st = bpath_isis_tilfa_audit(&topo, plr, NULL, mode, ents,
                                    (size_t)topo.n, &n_ents, &sum);
        if (st != BPATH_ISIS_OK) {
          fprintf(stderr, "tilfa error: %s\n", bpath_isis_status_str(st));
          rc = 1;
        } else {
          printf("TI-LFA PLR=%s coverage=%.2f%% (0-SID=%u 1-SID=%u 2-SID=%u "
                 "3+SID=%u MSD-viol=%u) %.3f ms\n",
                 argv[3], sum.coverage_pct, sum.count_0sid_lfa, sum.count_1sid,
                 sum.count_2sid, sum.count_3plus_sid, sum.msd_violations,
                 sum.elapsed_ms);
          for (size_t i = 0u; i < n_ents; i++) {
            const char *dnm = topo.hostnames[ents[i].dst]
                                  ? topo.hostnames[ents[i].dst]
                                  : "?";
            printf("  dst=%-16s pre=%-6u post=%-6u sids=%u tier=%s%s\n", dnm,
                   ents[i].pre_dist, ents[i].post_dist,
                   (unsigned)ents[i].sid_count,
                   bpath_isis_tilfa_tier_str((bpath_isis_tilfa_tier)ents[i].tier),
                   ents[i].msd_exceeded ? " [MSD-EXCEEDED]" : "");
          }
        }
        free(ents);
      }
    }
  } else if (strcmp(argv[1], "sweep") == 0) {
    bpath_isis_sweep_mode mode = BPATH_ISIS_SWEEP_N1_LINKS;
    if (argc >= 4) {
      if (strcmp(argv[3], "n2") == 0)
        mode = BPATH_ISIS_SWEEP_N2_LINKS;
      else if (strcmp(argv[3], "node") == 0)
        mode = BPATH_ISIS_SWEEP_NODES;
      else if (strcmp(argv[3], "srlg") == 0)
        mode = BPATH_ISIS_SWEEP_SRLGS;
    }
    uint32_t nt = (argc >= 5) ? (uint32_t)strtoul(argv[4], NULL, 10) : 0u;
    bpath_isis_demand *dems =
        (bpath_isis_demand *)calloc(sp.n_dems ? sp.n_dems : 1u, sizeof(*dems));
    size_t valid_d = 0u;
    for (size_t i = 0u; i < sp.n_dems; i++) {
      node_t u = bpath_isis_find_node(&topo, sp.dem_src[i]);
      node_t v = bpath_isis_find_node(&topo, sp.dem_dst[i]);
      if (u != NODE_MAX && v != NODE_MAX) {
        dems[valid_d].src = u;
        dems[valid_d].dst = v;
        dems[valid_d].mbps = sp.dem_mbps[i];
        valid_d++;
      }
    }
    bpath_isis_sweep_report rep;
    st = bpath_isis_failure_sweep(&topo, NULL, mode, dems, valid_d, nt, NULL,
                                  0u, &rep);
    if (st != BPATH_ISIS_OK) {
      fprintf(stderr, "sweep error: %s\n", bpath_isis_status_str(st));
      rc = 1;
    } else {
      printf("Sweep scenarios=%llu congested=%llu drops=%llu worst_util=%.2f%% "
             "max_drop=%.2f Mbps (%.3f ms)\n",
             (unsigned long long)rep.scenarios_evaluated,
             (unsigned long long)rep.scenarios_with_congestion,
             (unsigned long long)rep.scenarios_with_drops,
             rep.worst_utilization_pct, rep.max_dropped_mbps, rep.elapsed_ms);
    }
    free(dems);
  } else {
    print_usage(argv[0]);
    rc = 1;
  }

  bpath_isis_topology_free(&topo);
  cli_spec_free(&sp);
  return rc;
}
