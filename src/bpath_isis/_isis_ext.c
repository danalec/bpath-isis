// _isis_ext.c -- Zero-dependency, GIL-releasing CPython C99 extension for
// bpath-isis (Service Provider IS-IS ECMP, Flex-Algo, TI-LFA, N-1/N-2 Sweep &
// Fortz-Thorup Metric Optimizer).

#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include "bpath_isis.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
  PyObject_HEAD bpath_isis_topology topo;
  int initialized;
} PyIsisTopology;

static PyTypeObject PyIsisTopologyType;

static int parse_metric_str(const char *s, uint8_t *out) {
  if (!s || strcmp(s, "igp") == 0) {
    *out = (uint8_t)BPATH_ISIS_METRIC_IGP;
    return 1;
  }
  if (strcmp(s, "delay") == 0 || strcmp(s, "delay_us") == 0) {
    *out = (uint8_t)BPATH_ISIS_METRIC_DELAY_US;
    return 1;
  }
  if (strcmp(s, "te") == 0 || strcmp(s, "te_metric") == 0) {
    *out = (uint8_t)BPATH_ISIS_METRIC_TE;
    return 1;
  }
  PyErr_Format(PyExc_ValueError,
               "unknown metric '%s' (expected 'igp', 'delay', or 'te')", s);
  return 0;
}

static int resolve_node_obj(const bpath_isis_topology *topo, PyObject *obj,
                            node_t *out) {
  if (PyLong_Check(obj)) {
    unsigned long long v = PyLong_AsUnsignedLongLong(obj);
    if (PyErr_Occurred()) {
      PyErr_Clear();
      PyErr_SetString(PyExc_ValueError, "negative or invalid node index");
      return 0;
    }
    if (v < (unsigned long long)topo->n) {
      *out = (node_t)v;
      return 1;
    }
    node_t by_id = bpath_isis_find_node_id(topo, (bpath_isis_node_id)v);
    if (by_id != NODE_MAX) {
      *out = by_id;
      return 1;
    }
    PyErr_Format(PyExc_KeyError, "node index/id %llu not in topology", v);
    return 0;
  }
  if (PyUnicode_Check(obj)) {
    const char *s = PyUnicode_AsUTF8(obj);
    if (!s)
      return 0;
    node_t idx = bpath_isis_find_node(topo, s);
    if (idx == NODE_MAX) {
      PyErr_Format(PyExc_KeyError, "router '%s' not found in topology", s);
      return 0;
    }
    *out = idx;
    return 1;
  }
  PyErr_SetString(PyExc_TypeError,
                  "router identifier must be str (hostname/System-ID) or int");
  return 0;
}

static int parse_node_id_any(PyObject *obj, bpath_isis_node_id *out) {
  if (PyLong_Check(obj)) {
    unsigned long long v = PyLong_AsUnsignedLongLong(obj);
    if (PyErr_Occurred())
      return 0;
    *out = (bpath_isis_node_id)v;
    return 1;
  }
  if (PyUnicode_Check(obj)) {
    const char *s = PyUnicode_AsUTF8(obj);
    if (!s)
      return 0;
    if (bpath_isis_parse_node_id(s, out) != BPATH_ISIS_OK) {
      PyErr_Format(PyExc_ValueError, "invalid IS-IS System-ID '%s'", s);
      return 0;
    }
    return 1;
  }
  PyErr_SetString(PyExc_TypeError, "System-ID must be str or int");
  return 0;
}

static PyObject *node_label_py(const bpath_isis_topology *topo, node_t v) {
  if (v >= topo->n)
    Py_RETURN_NONE;
  if (topo->hostnames && topo->hostnames[v] != NULL)
    return PyUnicode_FromString(topo->hostnames[v]);
  char buf[24];
  (void)bpath_isis_format_node_id(topo->node_ids[v], buf, sizeof(buf));
  return PyUnicode_FromString(buf);
}

static void raise_isis_status(bpath_isis_status st) {
  const char *msg = bpath_isis_status_str(st);
  if (st == BPATH_ISIS_ERR_ALLOC)
    PyErr_SetString(PyExc_MemoryError, msg);
  else if (st == BPATH_ISIS_ERR_BAD_NODE)
    PyErr_SetString(PyExc_KeyError, msg);
  else
    PyErr_SetString(PyExc_ValueError, msg);
}

static int parse_demands_seq(const bpath_isis_topology *topo, PyObject *seq_obj,
                             bpath_isis_demand **out_dems, size_t *out_len) {
  PyObject *fast = PySequence_Fast(seq_obj, "demands must be a sequence");
  if (!fast)
    return 0;
  Py_ssize_t n = PySequence_Fast_GET_SIZE(fast);
  bpath_isis_demand *dems = (bpath_isis_demand *)calloc(
      (n > 0) ? (size_t)n : 1u, sizeof(bpath_isis_demand));
  if (!dems) {
    Py_DECREF(fast);
    PyErr_NoMemory();
    return 0;
  }
  PyObject **items = PySequence_Fast_ITEMS(fast);
  for (Py_ssize_t i = 0; i < n; i++) {
    PyObject *it = items[i];
    PyObject *o_src = NULL, *o_dst = NULL, *o_mbps = NULL;
    if (PyDict_Check(it)) {
      o_src = PyDict_GetItemString(it, "src");
      o_dst = PyDict_GetItemString(it, "dst");
      o_mbps = PyDict_GetItemString(it, "mbps");
      if (!o_src || !o_dst || !o_mbps) {
        free(dems);
        Py_DECREF(fast);
        PyErr_SetString(PyExc_ValueError,
                        "demand dict requires 'src', 'dst', and 'mbps'");
        return 0;
      }
    } else if (PyTuple_Check(it) || PyList_Check(it)) {
      if (PySequence_Size(it) != 3) {
        free(dems);
        Py_DECREF(fast);
        PyErr_SetString(PyExc_ValueError,
                        "demand tuple must be (src, dst, mbps)");
        return 0;
      }
      o_src = PySequence_GetItem(it, 0);
      o_dst = PySequence_GetItem(it, 1);
      o_mbps = PySequence_GetItem(it, 2);
      node_t u = 0u, v = 0u;
      double mb = PyFloat_AsDouble(o_mbps);
      int ok = !PyErr_Occurred() && resolve_node_obj(topo, o_src, &u) &&
               resolve_node_obj(topo, o_dst, &v);
      Py_XDECREF(o_src);
      Py_XDECREF(o_dst);
      Py_XDECREF(o_mbps);
      if (!ok) {
        free(dems);
        Py_DECREF(fast);
        return 0;
      }
      dems[i].src = u;
      dems[i].dst = v;
      dems[i].mbps = mb;
      continue;
    } else {
      free(dems);
      Py_DECREF(fast);
      PyErr_SetString(PyExc_TypeError,
                      "each demand must be (src, dst, mbps) or dict");
      return 0;
    }
    double mb = PyFloat_AsDouble(o_mbps);
    if (PyErr_Occurred() || !resolve_node_obj(topo, o_src, &dems[i].src) ||
        !resolve_node_obj(topo, o_dst, &dems[i].dst)) {
      free(dems);
      Py_DECREF(fast);
      return 0;
    }
    dems[i].mbps = mb;
  }
  Py_DECREF(fast);
  *out_dems = dems;
  *out_len = (size_t)n;
  return 1;
}

static void PyIsisTopology_dealloc(PyIsisTopology *self) {
  if (self->initialized) {
    bpath_isis_topology_free(&self->topo);
    self->initialized = 0;
  }
  Py_TYPE(self)->tp_free((PyObject *)self);
}

static int PyIsisTopology_init(PyIsisTopology *self, PyObject *args,
                               PyObject *kwds) {
  static char *kwlist[] = {"nodes",
                           "links",
                           "level",
                           "enforce_two_way",
                           "exclude_max_metric",
                           "deduplicate_parallel",
                           NULL};
  PyObject *nodes_obj = NULL;
  PyObject *links_obj = NULL;
  int level = 2;
  int enforce_two_way = 1;
  int exclude_max_metric = 0;
  int deduplicate_parallel = 0;

  if (!PyArg_ParseTupleAndKeywords(
          args, kwds, "OO|ippp", kwlist, &nodes_obj, &links_obj, &level,
          &enforce_two_way, &exclude_max_metric, &deduplicate_parallel))
    return -1;

  if (self->initialized) {
    bpath_isis_topology_free(&self->topo);
    self->initialized = 0;
  }

  PyObject *n_fast = PySequence_Fast(nodes_obj, "nodes must be a sequence");
  if (!n_fast)
    return -1;
  PyObject *l_fast = PySequence_Fast(links_obj, "links must be a sequence");
  if (!l_fast) {
    Py_DECREF(n_fast);
    return -1;
  }

  Py_ssize_t nn = PySequence_Fast_GET_SIZE(n_fast);
  Py_ssize_t nl = PySequence_Fast_GET_SIZE(l_fast);

  bpath_isis_raw_node *rnodes = (bpath_isis_raw_node *)calloc(
      (nn > 0) ? (size_t)nn : 1u, sizeof(bpath_isis_raw_node));
  bpath_isis_raw_link *rlinks = (bpath_isis_raw_link *)calloc(
      (nl > 0) ? (size_t)nl : 1u, sizeof(bpath_isis_raw_link));
  if (!rnodes || !rlinks) {
    free(rnodes);
    free(rlinks);
    Py_DECREF(n_fast);
    Py_DECREF(l_fast);
    PyErr_NoMemory();
    return -1;
  }

  PyObject **n_items = PySequence_Fast_ITEMS(n_fast);
  for (Py_ssize_t i = 0; i < nn; i++) {
    PyObject *d = n_items[i];
    if (!PyDict_Check(d)) {
      free(rnodes);
      free(rlinks);
      Py_DECREF(n_fast);
      Py_DECREF(l_fast);
      PyErr_SetString(PyExc_TypeError, "each node entry must be a dict");
      return -1;
    }
    PyObject *o_id = PyDict_GetItemString(d, "id");
    if (!o_id)
      o_id = PyDict_GetItemString(d, "sysid");
    if (!o_id || !parse_node_id_any(o_id, &rnodes[i].id)) {
      if (!o_id)
        PyErr_SetString(PyExc_ValueError, "node dict missing 'id'/'sysid'");
      free(rnodes);
      free(rlinks);
      Py_DECREF(n_fast);
      Py_DECREF(l_fast);
      return -1;
    }
    PyObject *o_hn = PyDict_GetItemString(d, "hostname");
    if (o_hn && o_hn != Py_None) {
      rnodes[i].hostname = PyUnicode_AsUTF8(o_hn);
      if (!rnodes[i].hostname) {
        free(rnodes);
        free(rlinks);
        Py_DECREF(n_fast);
        Py_DECREF(l_fast);
        return -1;
      }
    }
    PyObject *o_loc = PyDict_GetItemString(d, "srv6_locator");
    if (o_loc && o_loc != Py_None) {
      rnodes[i].srv6_locator = PyUnicode_AsUTF8(o_loc);
      if (!rnodes[i].srv6_locator) {
        free(rnodes);
        free(rlinks);
        Py_DECREF(n_fast);
        Py_DECREF(l_fast);
        return -1;
      }
    }
    uint32_t fl = (level == 1) ? (uint32_t)BPATH_ISIS_NODE_L1
                               : (uint32_t)BPATH_ISIS_NODE_L2;
    PyObject *o_fl = PyDict_GetItemString(d, "flags");
    if (o_fl && o_fl != Py_None)
      fl = (uint32_t)PyLong_AsUnsignedLong(o_fl);
    PyObject *o_ol = PyDict_GetItemString(d, "overload");
    if (o_ol && PyObject_IsTrue(o_ol))
      fl |= (uint32_t)BPATH_ISIS_NODE_OVERLOAD;
    PyObject *o_att = PyDict_GetItemString(d, "attached");
    if (o_att && PyObject_IsTrue(o_att))
      fl |= (uint32_t)BPATH_ISIS_NODE_ATTACHED;
    rnodes[i].flags = fl;

    PyObject *o_sid = PyDict_GetItemString(d, "node_sid");
    if (o_sid && o_sid != Py_None)
      rnodes[i].node_sid = (uint32_t)PyLong_AsUnsignedLong(o_sid);
    PyObject *o_msd = PyDict_GetItemString(d, "node_msd");
    if (o_msd && o_msd != Py_None)
      rnodes[i].node_msd = (uint8_t)PyLong_AsUnsignedLong(o_msd);
    PyObject *o_fam = PyDict_GetItemString(d, "flex_algo_mask");
    if (o_fam && o_fam != Py_None)
      rnodes[i].flex_algo_mask = PyLong_AsUnsignedLongLong(o_fam);
    if (PyErr_Occurred()) {
      free(rnodes);
      free(rlinks);
      Py_DECREF(n_fast);
      Py_DECREF(l_fast);
      return -1;
    }
  }

  PyObject **l_items = PySequence_Fast_ITEMS(l_fast);
  for (Py_ssize_t i = 0; i < nl; i++) {
    PyObject *d = l_items[i];
    if (!PyDict_Check(d)) {
      free(rnodes);
      free(rlinks);
      Py_DECREF(n_fast);
      Py_DECREF(l_fast);
      PyErr_SetString(PyExc_TypeError, "each link entry must be a dict");
      return -1;
    }
    PyObject *o_s = PyDict_GetItemString(d, "src");
    PyObject *o_t = PyDict_GetItemString(d, "dst");
    if (!o_s || !o_t || !parse_node_id_any(o_s, &rlinks[i].src) ||
        !parse_node_id_any(o_t, &rlinks[i].dst)) {
      if (!o_s || !o_t)
        PyErr_SetString(PyExc_ValueError, "link dict requires 'src' and 'dst'");
      free(rnodes);
      free(rlinks);
      Py_DECREF(n_fast);
      Py_DECREF(l_fast);
      return -1;
    }
    PyObject *o_igp = PyDict_GetItemString(d, "igp_metric");
    if (!o_igp)
      o_igp = PyDict_GetItemString(d, "metric");
    rlinks[i].igp_metric =
        o_igp ? (uint32_t)PyLong_AsUnsignedLong(o_igp) : 10u;

    PyObject *o_te = PyDict_GetItemString(d, "te_metric");
    if (o_te && o_te != Py_None)
      rlinks[i].te_metric = (uint32_t)PyLong_AsUnsignedLong(o_te);
    PyObject *o_dly = PyDict_GetItemString(d, "delay_us");
    if (o_dly && o_dly != Py_None)
      rlinks[i].delay_us = (uint32_t)PyLong_AsUnsignedLong(o_dly);
    PyObject *o_cap = PyDict_GetItemString(d, "capacity_mbps");
    if (o_cap && o_cap != Py_None)
      rlinks[i].capacity_mbps = PyFloat_AsDouble(o_cap);
    PyObject *o_aff = PyDict_GetItemString(d, "affinity_mask");
    if (o_aff && o_aff != Py_None)
      rlinks[i].affinity_mask = PyLong_AsUnsignedLongLong(o_aff);
    PyObject *o_srlg = PyDict_GetItemString(d, "srlg_id");
    if (o_srlg && o_srlg != Py_None)
      rlinks[i].srlg_id = (uint32_t)PyLong_AsUnsignedLong(o_srlg);
    PyObject *o_asid = PyDict_GetItemString(d, "adj_sid");
    if (o_asid && o_asid != Py_None)
      rlinks[i].adj_sid = (uint32_t)PyLong_AsUnsignedLong(o_asid);
    PyObject *o_lid = PyDict_GetItemString(d, "link_id");
    if (o_lid && o_lid != Py_None)
      rlinks[i].link_id = (uint32_t)PyLong_AsUnsignedLong(o_lid);
    PyObject *o_lv = PyDict_GetItemString(d, "level");
    rlinks[i].level =
        o_lv ? (uint8_t)PyLong_AsUnsignedLong(o_lv) : (uint8_t)level;

    if (PyErr_Occurred()) {
      free(rnodes);
      free(rlinks);
      Py_DECREF(n_fast);
      Py_DECREF(l_fast);
      return -1;
    }
  }

  bpath_isis_compile_opts copts = bpath_isis_compile_opts_default();
  copts.level = (uint8_t)level;
  copts.enforce_two_way = enforce_two_way;
  copts.exclude_max_metric = exclude_max_metric;
  copts.deduplicate_parallel = deduplicate_parallel;

  bpath_isis_status st;
  Py_BEGIN_ALLOW_THREADS
  st = bpath_isis_compile_topology(rnodes, (size_t)nn, rlinks, (size_t)nl,
                                   &copts, &self->topo);
  Py_END_ALLOW_THREADS

  free(rnodes);
  free(rlinks);
  Py_DECREF(n_fast);
  Py_DECREF(l_fast);

  if (st != BPATH_ISIS_OK) {
    raise_isis_status(st);
    return -1;
  }
  self->initialized = 1;
  return 0;
}

static PyObject *PyIsisTopology_nodes(PyIsisTopology *self,
                                      PyObject *Py_UNUSED(ignored)) {
  const bpath_isis_topology *t = &self->topo;
  PyObject *lst = PyList_New((Py_ssize_t)t->n);
  if (!lst)
    return NULL;
  for (node_t i = 0u; i < t->n; i++) {
    char idbuf[24];
    (void)bpath_isis_format_node_id(t->node_ids[i], idbuf, sizeof(idbuf));
    uint32_t fl = t->node_flags[i];
    PyObject *d = Py_BuildValue(
        "{s:k,s:s,s:s,s:O,s:O,s:O,s:k,s:k,s:s}", "index", (unsigned long)i,
        "sysid", idbuf, "hostname", t->hostnames[i] ? t->hostnames[i] : idbuf,
        "is_pseudonode",
        (fl & BPATH_ISIS_NODE_PSEUDONODE) ? Py_True : Py_False, "overload",
        (fl & BPATH_ISIS_NODE_OVERLOAD) ? Py_True : Py_False, "attached",
        (fl & BPATH_ISIS_NODE_ATTACHED) ? Py_True : Py_False, "node_sid",
        (unsigned long)t->node_sids[i], "node_msd",
        (unsigned long)t->node_msds[i], "srv6_locator",
        t->srv6_locators[i] ? t->srv6_locators[i] : "");
    if (!d) {
      Py_DECREF(lst);
      return NULL;
    }
    PyList_SET_ITEM(lst, (Py_ssize_t)i, d);
  }
  return lst;
}

static PyObject *PyIsisTopology_links(PyIsisTopology *self,
                                      PyObject *Py_UNUSED(ignored)) {
  const bpath_isis_topology *t = &self->topo;
  PyObject *lst = PyList_New((Py_ssize_t)t->full_csr.m);
  if (!lst)
    return NULL;
  for (node_t e = 0u; e < t->full_csr.m; e++) {
    const bpath_isis_arc_meta *a = &t->arcs[e];
    char su[24], sv[24];
    (void)bpath_isis_format_node_id(t->node_ids[a->u], su, sizeof(su));
    (void)bpath_isis_format_node_id(t->node_ids[a->v], sv, sizeof(sv));
    PyObject *d = Py_BuildValue(
        "{s:k,s:k,s:k,s:s,s:s,s:s,s:s,s:k,s:k,s:k,s:d,s:K,s:k,s:k,s:k}",
        "arc_index", (unsigned long)e, "u", (unsigned long)a->u, "v",
        (unsigned long)a->v, "src_sysid", su, "dst_sysid", sv, "src_name",
        t->hostnames[a->u] ? t->hostnames[a->u] : su, "dst_name",
        t->hostnames[a->v] ? t->hostnames[a->v] : sv, "igp_metric",
        (unsigned long)a->igp_metric, "te_metric", (unsigned long)a->te_metric,
        "delay_us", (unsigned long)a->delay_us, "capacity_mbps",
        a->capacity_mbps, "affinity_mask",
        (unsigned long long)a->affinity_mask, "srlg_id",
        (unsigned long)a->srlg_id, "adj_sid", (unsigned long)a->adj_sid,
        "bidir_pair_id", (unsigned long)a->bidir_pair_id);
    if (!d) {
      Py_DECREF(lst);
      return NULL;
    }
    PyList_SET_ITEM(lst, (Py_ssize_t)e, d);
  }
  return lst;
}

static PyObject *PyIsisTopology_find_node(PyIsisTopology *self,
                                          PyObject *arg) {
  node_t idx = NODE_MAX;
  if (!resolve_node_obj(&self->topo, arg, &idx))
    return NULL;
  return PyLong_FromUnsignedLong((unsigned long)idx);
}

static PyObject *build_spf_py_dict(const bpath_isis_topology *t,
                                   const bpath_isis_spf_result *res) {
  PyObject *dists = PyDict_New();
  PyObject *ways = PyDict_New();
  PyObject *nhs = PyDict_New();
  if (!dists || !ways || !nhs) {
    Py_XDECREF(dists);
    Py_XDECREF(ways);
    Py_XDECREF(nhs);
    return NULL;
  }
  for (node_t v = 0u; v < t->n; v++) {
    if ((t->node_flags[v] & BPATH_ISIS_NODE_PSEUDONODE) != 0u)
      continue;
    PyObject *lbl = node_label_py(t, v);
    if (!lbl)
      goto fail;
    if (res->dist[v] == BPATH_ISIS_UNREACHABLE) {
      PyDict_SetItem(dists, lbl, Py_None);
      PyObject *z = PyLong_FromLong(0);
      PyDict_SetItem(ways, lbl, z);
      Py_DECREF(z);
      PyObject *empty = PyList_New(0);
      PyDict_SetItem(nhs, lbl, empty);
      Py_DECREF(empty);
    } else {
      PyObject *dv = PyLong_FromUnsignedLong((unsigned long)res->dist[v]);
      PyDict_SetItem(dists, lbl, dv);
      Py_DECREF(dv);
      PyObject *wv = PyLong_FromUnsignedLong((unsigned long)res->ecmp_ways[v]);
      PyDict_SetItem(ways, lbl, wv);
      Py_DECREF(wv);

      PyObject *nh_list = PyList_New(0);
      uint64_t m = res->nh_mask[v];
      while (m != 0ULL) {
        uint32_t bit = dmmsy_ctz64(m);
        m &= (m - 1ULL);
        PyObject *nl = node_label_py(t, res->nh_catalog[bit]);
        PyList_Append(nh_list, nl);
        Py_DECREF(nl);
      }
      PyDict_SetItem(nhs, lbl, nh_list);
      Py_DECREF(nh_list);
    }
    Py_DECREF(lbl);
  }

  PyObject *out = Py_BuildValue(
      "{s:k,s:s,s:d,s:N,s:N,s:N}", "settled_routers",
      (unsigned long)res->settled_routers, "executor",
      bpath_executor_str(res->executor_used), "elapsed_ms", res->elapsed_ms,
      "distances", dists, "ecmp_ways", ways, "next_hops", nhs);
  return out;

fail:
  Py_DECREF(dists);
  Py_DECREF(ways);
  Py_DECREF(nhs);
  return NULL;
}

static PyObject *PyIsisTopology_spf_ecmp(PyIsisTopology *self, PyObject *args,
                                         PyObject *kwds) {
  static char *kwlist[] = {"root",        "algo_id",     "metric",
                           "exclude_any", "include_any", "include_all",
                           "max_ecmp",    "failed_srlg", "bpath_flags",
                           NULL};
  PyObject *root_obj = NULL;
  unsigned int algo_id = 0u;
  const char *metric_s = "igp";
  unsigned long long excl = 0ULL, inc_any = 0ULL, inc_all = 0ULL;
  unsigned int max_ecmp = 64u, failed_srlg = 0u, bpath_flags = 0u;

  if (!PyArg_ParseTupleAndKeywords(args, kwds, "O|IsKKKIII", kwlist, &root_obj,
                                   &algo_id, &metric_s, &excl, &inc_any,
                                   &inc_all, &max_ecmp, &failed_srlg,
                                   &bpath_flags))
    return NULL;

  node_t root = 0u;
  if (!resolve_node_obj(&self->topo, root_obj, &root))
    return NULL;

  bpath_isis_fad fad = bpath_isis_fad_default();
  fad.algo_id = (uint8_t)algo_id;
  if (!parse_metric_str(metric_s, &fad.metric_type))
    return NULL;
  fad.exclude_any = (uint64_t)excl;
  fad.include_any = (uint64_t)inc_any;
  fad.include_all = (uint64_t)inc_all;
  fad.max_ecmp = max_ecmp;
  fad.bpath_flags = bpath_flags;

  bpath_isis_knockout ko;
  memset(&ko, 0, sizeof(ko));
  ko.failed_srlg_id = failed_srlg;
  const bpath_isis_knockout *ko_ptr = (failed_srlg != 0u) ? &ko : NULL;

  bpath_isis_spf_result res;
  if (bpath_isis_spf_result_alloc(self->topo.n, &res) != BPATH_ISIS_OK)
    return PyErr_NoMemory();

  bpath_isis_status st;
  Py_BEGIN_ALLOW_THREADS
  st = bpath_isis_spf_ecmp(&self->topo, root, &fad, ko_ptr, &res);
  Py_END_ALLOW_THREADS

  if (st != BPATH_ISIS_OK) {
    bpath_isis_spf_result_free(&res);
    raise_isis_status(st);
    return NULL;
  }
  PyObject *out = build_spf_py_dict(&self->topo, &res);
  bpath_isis_spf_result_free(&res);
  return out;
}

static PyObject *PyIsisTopology_flex_algo_batch(PyIsisTopology *self,
                                                PyObject *args,
                                                PyObject *kwds) {
  static char *kwlist[] = {"root", "fads", "threads", NULL};
  PyObject *root_obj = NULL, *fads_obj = NULL;
  unsigned int threads = 0u;
  if (!PyArg_ParseTupleAndKeywords(args, kwds, "OO|I", kwlist, &root_obj,
                                   &fads_obj, &threads))
    return NULL;

  node_t root = 0u;
  if (!resolve_node_obj(&self->topo, root_obj, &root))
    return NULL;

  PyObject *fast = PySequence_Fast(fads_obj, "fads must be a sequence");
  if (!fast)
    return NULL;
  Py_ssize_t k = PySequence_Fast_GET_SIZE(fast);
  bpath_isis_fad *fads = (bpath_isis_fad *)calloc((k > 0) ? (size_t)k : 1u,
                                                  sizeof(bpath_isis_fad));
  bpath_isis_spf_result *results = (bpath_isis_spf_result *)calloc(
      (k > 0) ? (size_t)k : 1u, sizeof(bpath_isis_spf_result));
  if (!fads || !results) {
    free(fads);
    free(results);
    Py_DECREF(fast);
    return PyErr_NoMemory();
  }

  for (Py_ssize_t i = 0; i < k; i++) {
    fads[i] = bpath_isis_fad_default();
    PyObject *d = PySequence_Fast_GET_ITEM(fast, i);
    if (!PyDict_Check(d)) {
      PyErr_SetString(PyExc_TypeError, "each FAD entry must be a dict");
      goto fail;
    }
    PyObject *oa = PyDict_GetItemString(d, "algo_id");
    if (oa)
      fads[i].algo_id = (uint8_t)PyLong_AsUnsignedLong(oa);
    PyObject *om = PyDict_GetItemString(d, "metric");
    if (om && !parse_metric_str(PyUnicode_AsUTF8(om), &fads[i].metric_type))
      goto fail;
    PyObject *oe = PyDict_GetItemString(d, "exclude_any");
    if (oe)
      fads[i].exclude_any = PyLong_AsUnsignedLongLong(oe);
    PyObject *oia = PyDict_GetItemString(d, "include_any");
    if (oia)
      fads[i].include_any = PyLong_AsUnsignedLongLong(oia);
    PyObject *oil = PyDict_GetItemString(d, "include_all");
    if (oil)
      fads[i].include_all = PyLong_AsUnsignedLongLong(oil);
    PyObject *ome = PyDict_GetItemString(d, "max_ecmp");
    if (ome)
      fads[i].max_ecmp = (uint32_t)PyLong_AsUnsignedLong(ome);
    if (PyErr_Occurred())
      goto fail;
    if (bpath_isis_spf_result_alloc(self->topo.n, &results[i]) !=
        BPATH_ISIS_OK) {
      PyErr_NoMemory();
      goto fail;
    }
  }
  Py_DECREF(fast);
  fast = NULL;

  bpath_isis_status st;
  Py_BEGIN_ALLOW_THREADS
  st = bpath_isis_flex_algo_batch(&self->topo, root, fads, (size_t)k, threads,
                                  results);
  Py_END_ALLOW_THREADS

  if (st != BPATH_ISIS_OK) {
    raise_isis_status(st);
    goto fail;
  }

  PyObject *out_list = PyList_New(k);
  if (!out_list)
    goto fail;
  for (Py_ssize_t i = 0; i < k; i++) {
    PyObject *one = build_spf_py_dict(&self->topo, &results[i]);
    if (!one) {
      Py_DECREF(out_list);
      goto fail;
    }
    PyList_SET_ITEM(out_list, i, one);
  }
  for (Py_ssize_t i = 0; i < k; i++)
    bpath_isis_spf_result_free(&results[i]);
  free(results);
  free(fads);
  return out_list;

fail:
  if (fast)
    Py_DECREF(fast);
  for (Py_ssize_t i = 0; i < k; i++)
    bpath_isis_spf_result_free(&results[i]);
  free(results);
  free(fads);
  return NULL;
}

static PyObject *PyIsisTopology_nearest_l1l2(PyIsisTopology *self,
                                             PyObject *Py_UNUSED(ignored)) {
  const bpath_isis_topology *t = &self->topo;
  bpath_isis_l1_exit *exits =
      (bpath_isis_l1_exit *)calloc((size_t)t->n, sizeof(*exits));
  if (!exits)
    return PyErr_NoMemory();

  bpath_isis_status st;
  Py_BEGIN_ALLOW_THREADS
  st = bpath_isis_nearest_l1l2(t, exits);
  Py_END_ALLOW_THREADS

  if (st != BPATH_ISIS_OK) {
    free(exits);
    raise_isis_status(st);
    return NULL;
  }

  PyObject *out = PyDict_New();
  if (!out) {
    free(exits);
    return NULL;
  }
  for (node_t v = 0u; v < t->n; v++) {
    if ((t->node_flags[v] & BPATH_ISIS_NODE_PSEUDONODE) != 0u)
      continue;
    PyObject *lbl = node_label_py(t, v);
    PyObject *b_lbl = (exits[v].exit_border != NODE_MAX)
                          ? node_label_py(t, exits[v].exit_border)
                          : Py_NewRef(Py_None);
    PyObject *d_val =
        (exits[v].dist != BPATH_ISIS_UNREACHABLE)
            ? PyLong_FromUnsignedLong((unsigned long)exits[v].dist)
            : Py_NewRef(Py_None);
    PyObject *rec = Py_BuildValue("{s:N,s:N}", "exit_border", b_lbl, "distance",
                                  d_val);
    PyDict_SetItem(out, lbl, rec);
    Py_DECREF(lbl);
    Py_DECREF(rec);
  }
  free(exits);
  return out;
}

static PyObject *PyIsisTopology_route_demands(PyIsisTopology *self,
                                              PyObject *args, PyObject *kwds) {
  static char *kwlist[] = {"demands",     "algo_id",     "metric",
                           "exclude_any", "include_any", "include_all",
                           "max_ecmp",    "threads",     NULL};
  PyObject *dems_obj = NULL;
  unsigned int algo_id = 0u, max_ecmp = 64u, threads = 0u;
  const char *metric_s = "igp";
  unsigned long long excl = 0ULL, inc_any = 0ULL, inc_all = 0ULL;

  if (!PyArg_ParseTupleAndKeywords(args, kwds, "O|IsKKKII", kwlist, &dems_obj,
                                   &algo_id, &metric_s, &excl, &inc_any,
                                   &inc_all, &max_ecmp, &threads))
    return NULL;

  bpath_isis_fad fad = bpath_isis_fad_default();
  fad.algo_id = (uint8_t)algo_id;
  if (!parse_metric_str(metric_s, &fad.metric_type))
    return NULL;
  fad.exclude_any = excl;
  fad.include_any = inc_any;
  fad.include_all = inc_all;
  fad.max_ecmp = max_ecmp;

  bpath_isis_demand *dems = NULL;
  size_t n_dems = 0u;
  if (!parse_demands_seq(&self->topo, dems_obj, &dems, &n_dems))
    return NULL;

  size_t m_full = self->topo.full_csr.m ? (size_t)self->topo.full_csr.m : 1u;
  double *loads = (double *)calloc(m_full, sizeof(double));
  if (!loads) {
    free(dems);
    return PyErr_NoMemory();
  }

  bpath_isis_traffic_summary sum;
  bpath_isis_status st;
  Py_BEGIN_ALLOW_THREADS
  st = bpath_isis_route_demands(&self->topo, &fad, NULL, dems, n_dems, threads,
                                loads, &sum);
  Py_END_ALLOW_THREADS
  free(dems);

  if (st != BPATH_ISIS_OK) {
    free(loads);
    raise_isis_status(st);
    return NULL;
  }

  PyObject *py_loads = PyList_New((Py_ssize_t)self->topo.full_csr.m);
  if (!py_loads) {
    free(loads);
    return NULL;
  }
  for (node_t e = 0u; e < self->topo.full_csr.m; e++)
    PyList_SET_ITEM(py_loads, (Py_ssize_t)e, PyFloat_FromDouble(loads[e]));
  free(loads);

  return Py_BuildValue(
      "{s:d,s:k,s:d,s:d,s:k,s:k,s:d,s:d,s:N}", "max_utilization_pct",
      sum.max_utilization_pct, "worst_arc",
      (unsigned long)((sum.worst_arc == NODE_MAX) ? 0u : sum.worst_arc),
      "delivered_mbps", sum.delivered_mbps, "dropped_mbps", sum.dropped_mbps,
      "congested_arcs", (unsigned long)sum.congested_arcs,
      "unreachable_demands", (unsigned long)sum.unreachable_demands,
      "fortz_thorup_cost", sum.fortz_thorup_cost, "elapsed_ms", sum.elapsed_ms,
      "arc_loads", py_loads);
}

static PyObject *PyIsisTopology_tilfa_audit(PyIsisTopology *self,
                                            PyObject *args, PyObject *kwds) {
  static char *kwlist[] = {"plr",         "mode",        "algo_id",
                           "metric",      "exclude_any", "include_any",
                           "include_all", "threads",     "bpath_flags",
                           NULL};
  PyObject *plr_obj = Py_None;
  const char *mode_s = "node";
  unsigned int algo_id = 0u, threads = 0u, bpath_flags = 0u;
  const char *metric_s = "igp";
  unsigned long long excl = 0ULL, inc_any = 0ULL, inc_all = 0ULL;

  if (!PyArg_ParseTupleAndKeywords(args, kwds, "|OsIsKKKII", kwlist, &plr_obj,
                                   &mode_s, &algo_id, &metric_s, &excl,
                                   &inc_any, &inc_all, &threads, &bpath_flags))
    return NULL;

  bpath_isis_protect_mode pmode = BPATH_ISIS_PROTECT_NODE;
  if (strcmp(mode_s, "link") == 0)
    pmode = BPATH_ISIS_PROTECT_LINK;
  else if (strcmp(mode_s, "node") == 0)
    pmode = BPATH_ISIS_PROTECT_NODE;
  else if (strcmp(mode_s, "srlg") == 0)
    pmode = BPATH_ISIS_PROTECT_SRLG;
  else {
    PyErr_Format(PyExc_ValueError,
                 "unknown protection mode '%s' (expected 'link', 'node', 'srlg')",
                 mode_s);
    return NULL;
  }

  bpath_isis_fad fad = bpath_isis_fad_default();
  fad.algo_id = (uint8_t)algo_id;
  if (!parse_metric_str(metric_s, &fad.metric_type))
    return NULL;
  fad.exclude_any = excl;
  fad.include_any = inc_any;
  fad.include_all = inc_all;
  fad.bpath_flags = bpath_flags;

  if (plr_obj == Py_None) {
    bpath_isis_tilfa_summary sum;
    bpath_isis_status st;
    Py_BEGIN_ALLOW_THREADS
    st = bpath_isis_tilfa_network_audit(&self->topo, &fad, pmode, threads,
                                        &sum);
    Py_END_ALLOW_THREADS
    if (st != BPATH_ISIS_OK) {
      raise_isis_status(st);
      return NULL;
    }
    return Py_BuildValue(
        "{s:k,s:k,s:k,s:k,s:k,s:k,s:k,s:k,s:d,s:d}", "protected_destinations",
        (unsigned long)sum.protected_destinations, "unprotected_destinations",
        (unsigned long)sum.unprotected_destinations, "count_0sid_lfa",
        (unsigned long)sum.count_0sid_lfa, "count_1sid",
        (unsigned long)sum.count_1sid, "count_2sid",
        (unsigned long)sum.count_2sid, "count_3plus_sid",
        (unsigned long)sum.count_3plus_sid, "msd_violations",
        (unsigned long)sum.msd_violations, "max_sids_required",
        (unsigned long)sum.max_sids_required, "coverage_pct", sum.coverage_pct,
        "elapsed_ms", sum.elapsed_ms);
  }

  node_t plr = 0u;
  if (!resolve_node_obj(&self->topo, plr_obj, &plr))
    return NULL;

  bpath_isis_tilfa_entry *ents = (bpath_isis_tilfa_entry *)calloc(
      (size_t)self->topo.n, sizeof(*ents));
  if (!ents)
    return PyErr_NoMemory();

  size_t n_ents = 0u;
  bpath_isis_tilfa_summary sum;
  bpath_isis_status st;
  Py_BEGIN_ALLOW_THREADS
  st = bpath_isis_tilfa_audit(&self->topo, plr, &fad, pmode, ents,
                              (size_t)self->topo.n, &n_ents, &sum);
  Py_END_ALLOW_THREADS

  if (st != BPATH_ISIS_OK) {
    free(ents);
    raise_isis_status(st);
    return NULL;
  }

  const bpath_isis_topology *t = &self->topo;
  PyObject *py_ents = PyList_New((Py_ssize_t)n_ents);
  if (!py_ents) {
    free(ents);
    return NULL;
  }

  for (size_t i = 0u; i < n_ents; i++) {
    const bpath_isis_tilfa_entry *e = &ents[i];
    uint8_t k_sids = (e->sid_count <= BPATH_ISIS_MAX_TIGHT_SIDS)
                         ? e->sid_count
                         : BPATH_ISIS_MAX_TIGHT_SIDS;
    PyObject *sid_list = PyList_New((Py_ssize_t)k_sids);
    PyObject *srv6_list = PyList_New(0);
    for (uint8_t s = 0u; s < k_sids; s++) {
      const char *kstr =
          (e->sids[s].kind == BPATH_ISIS_SID_NODE) ? "node" : "adj";
      PyObject *tlbl = node_label_py(t, e->sids[s].target_node);
      PyObject *so = Py_BuildValue(
          "{s:s,s:N,s:k}", "kind", kstr, "target", tlbl, "mpls_sid",
          (unsigned long)e->sids[s].mpls_sid);
      PyList_SET_ITEM(sid_list, (Py_ssize_t)s, so);

      // Synthesize SRv6 End / End.X uSID instruction when SRv6 locator exists!
      node_t tn = e->sids[s].target_node;
      if (tn < t->n && t->srv6_locators[tn] != NULL) {
        char usid_buf[128];
        if (e->sids[s].kind == BPATH_ISIS_SID_NODE) {
          (void)snprintf(usid_buf, sizeof(usid_buf), "%s",
                         t->srv6_locators[tn]);
        } else {
          // End.X adjacency function suffix derived from Adj-SID mod 0xFFFF
          unsigned int fn =
              (unsigned int)((e->sids[s].mpls_sid % 0xEFFFu) + 0x1000u);
          size_t sl = strlen(t->srv6_locators[tn]);
          if (sl >= 2u && strcmp(t->srv6_locators[tn] + sl - 2u, "::") == 0) {
            (void)snprintf(usid_buf, sizeof(usid_buf), "%.*s:%x::",
                           (int)(sl - 2u), t->srv6_locators[tn], fn);
          } else {
            (void)snprintf(usid_buf, sizeof(usid_buf), "%s:%x",
                           t->srv6_locators[tn], fn);
          }
        }
        PyObject *us = PyUnicode_FromString(usid_buf);
        PyList_Append(srv6_list, us);
        Py_DECREF(us);
      }
    }

    PyObject *dlbl = node_label_py(t, e->dst);
    PyObject *pnlbl = node_label_py(t, e->primary_nh);
    PyObject *bnlbl = (e->backup_nh != NODE_MAX) ? node_label_py(t, e->backup_nh)
                                                 : Py_NewRef(Py_None);
    PyObject *pdist =
        (e->post_dist != BPATH_ISIS_UNREACHABLE)
            ? PyLong_FromUnsignedLong((unsigned long)e->post_dist)
            : Py_NewRef(Py_None);

    PyObject *eo = Py_BuildValue(
        "{s:N,s:N,s:N,s:k,s:N,s:s,s:k,s:O,s:N,s:N}", "dst", dlbl,
        "primary_nh", pnlbl, "backup_nh", bnlbl, "pre_dist",
        (unsigned long)e->pre_dist, "post_dist", pdist, "tier",
        bpath_isis_tilfa_tier_str((bpath_isis_tilfa_tier)e->tier), "sid_count",
        (unsigned long)e->sid_count, "msd_exceeded",
        e->msd_exceeded ? Py_True : Py_False, "mpls_sids", sid_list,
        "srv6_sids", srv6_list);
    PyList_SET_ITEM(py_ents, (Py_ssize_t)i, eo);
  }
  free(ents);

  return Py_BuildValue(
      "{s:{s:k,s:k,s:k,s:k,s:k,s:k,s:k,s:k,s:d,s:d},s:N}", "summary",
      "protected_destinations", (unsigned long)sum.protected_destinations,
      "unprotected_destinations", (unsigned long)sum.unprotected_destinations,
      "count_0sid_lfa", (unsigned long)sum.count_0sid_lfa, "count_1sid",
      (unsigned long)sum.count_1sid, "count_2sid",
      (unsigned long)sum.count_2sid, "count_3plus_sid",
      (unsigned long)sum.count_3plus_sid, "msd_violations",
      (unsigned long)sum.msd_violations, "max_sids_required",
      (unsigned long)sum.max_sids_required, "coverage_pct", sum.coverage_pct,
      "elapsed_ms", sum.elapsed_ms, "entries", py_ents);
}

static PyObject *PyIsisTopology_failure_sweep(PyIsisTopology *self,
                                              PyObject *args, PyObject *kwds) {
  static char *kwlist[] = {"demands",           "mode",        "algo_id",
                           "metric",            "exclude_any", "include_any",
                           "include_all",       "max_ecmp",    "threads",
                           "include_scenarios", NULL};
  PyObject *dems_obj = NULL;
  const char *mode_s = "n-1";
  unsigned int algo_id = 0u, max_ecmp = 64u, threads = 0u;
  const char *metric_s = "igp";
  unsigned long long excl = 0ULL, inc_any = 0ULL, inc_all = 0ULL;
  int inc_scen = 0;

  if (!PyArg_ParseTupleAndKeywords(args, kwds, "O|sIsKKKIIp", kwlist, &dems_obj,
                                   &mode_s, &algo_id, &metric_s, &excl,
                                   &inc_any, &inc_all, &max_ecmp, &threads,
                                   &inc_scen))
    return NULL;

  bpath_isis_sweep_mode smode = BPATH_ISIS_SWEEP_N1_LINKS;
  size_t scen_cap = 0u;
  uint32_t P = self->topo.num_bidir_pairs;
  if (strcmp(mode_s, "n-1") == 0 || strcmp(mode_s, "n1") == 0) {
    smode = BPATH_ISIS_SWEEP_N1_LINKS;
    scen_cap = (size_t)P;
  } else if (strcmp(mode_s, "n-2") == 0 || strcmp(mode_s, "n2") == 0) {
    smode = BPATH_ISIS_SWEEP_N2_LINKS;
    scen_cap = (P >= 2u) ? (((size_t)P * ((size_t)P - 1u)) / 2u) : 0u;
  } else if (strcmp(mode_s, "node") == 0 || strcmp(mode_s, "nodes") == 0) {
    smode = BPATH_ISIS_SWEEP_NODES;
    scen_cap = (size_t)self->topo.n;
  } else if (strcmp(mode_s, "srlg") == 0 || strcmp(mode_s, "srlgs") == 0) {
    smode = BPATH_ISIS_SWEEP_SRLGS;
    scen_cap = (size_t)self->topo.num_srlgs;
  } else {
    PyErr_Format(PyExc_ValueError,
                 "unknown sweep mode '%s' (expected 'n-1', 'n-2', 'node', 'srlg')",
                 mode_s);
    return NULL;
  }

  bpath_isis_fad fad = bpath_isis_fad_default();
  fad.algo_id = (uint8_t)algo_id;
  if (!parse_metric_str(metric_s, &fad.metric_type))
    return NULL;
  fad.exclude_any = excl;
  fad.include_any = inc_any;
  fad.include_all = inc_all;
  fad.max_ecmp = max_ecmp;

  bpath_isis_demand *dems = NULL;
  size_t n_dems = 0u;
  if (!parse_demands_seq(&self->topo, dems_obj, &dems, &n_dems))
    return NULL;

  bpath_isis_sweep_scenario *scens = NULL;
  if (inc_scen && scen_cap > 0u) {
    scens = (bpath_isis_sweep_scenario *)calloc(scen_cap, sizeof(*scens));
    if (!scens) {
      free(dems);
      return PyErr_NoMemory();
    }
  }

  bpath_isis_sweep_report rep;
  bpath_isis_status st;
  Py_BEGIN_ALLOW_THREADS
  st = bpath_isis_failure_sweep(&self->topo, &fad, smode, dems, n_dems, threads,
                                scens, scens ? scen_cap : 0u, &rep);
  Py_END_ALLOW_THREADS
  free(dems);

  if (st != BPATH_ISIS_OK) {
    free(scens);
    raise_isis_status(st);
    return NULL;
  }

  PyObject *py_scens = Py_NewRef(Py_None);
  if (scens) {
    Py_DECREF(py_scens);
    size_t actual = (size_t)rep.scenarios_evaluated;
    if (actual > scen_cap)
      actual = scen_cap;
    py_scens = PyList_New((Py_ssize_t)actual);
    for (size_t i = 0u; i < actual; i++) {
      PyObject *idb = (scens[i].id_b != UINT32_MAX)
                          ? PyLong_FromUnsignedLong((unsigned long)scens[i].id_b)
                          : Py_NewRef(Py_None);
      PyObject *so = Py_BuildValue(
          "{s:k,s:N,s:d,s:d,s:k,s:k}", "id_a", (unsigned long)scens[i].id_a,
          "id_b", idb, "max_utilization_pct", scens[i].max_utilization_pct,
          "dropped_mbps", scens[i].dropped_mbps, "congested_arcs",
          (unsigned long)scens[i].congested_arcs, "unreachable_demands",
          (unsigned long)scens[i].unreachable_demands);
      PyList_SET_ITEM(py_scens, (Py_ssize_t)i, so);
    }
    free(scens);
  }

  return Py_BuildValue(
      "{s:K,s:K,s:K,s:d,s:d,s:k,s:k,s:d,s:N}", "scenarios_evaluated",
      (unsigned long long)rep.scenarios_evaluated, "scenarios_with_congestion",
      (unsigned long long)rep.scenarios_with_congestion, "scenarios_with_drops",
      (unsigned long long)rep.scenarios_with_drops, "worst_utilization_pct",
      rep.worst_utilization_pct, "max_dropped_mbps", rep.max_dropped_mbps,
      "worst_util_id_a",
      (unsigned long)((rep.worst_util_id_a == UINT32_MAX) ? 0u
                                                          : rep.worst_util_id_a),
      "worst_util_id_b",
      (unsigned long)((rep.worst_util_id_b == UINT32_MAX) ? 0u
                                                          : rep.worst_util_id_b),
      "elapsed_ms", rep.elapsed_ms, "scenarios", py_scens);
}

static PyObject *PyIsisTopology_optimize_metrics(PyIsisTopology *self,
                                                 PyObject *args,
                                                 PyObject *kwds) {
  static char *kwlist[] = {"demands",    "iterations", "min_metric",
                           "max_metric", "include_n1", "seed",
                           "threads",    NULL};
  PyObject *dems_obj = NULL;
  unsigned int iters = 200u, min_m = 10u, max_m = 10000u, threads = 0u;
  int inc_n1 = 0;
  unsigned long long seed = 0x1515B9A7ULL;

  if (!PyArg_ParseTupleAndKeywords(args, kwds, "O|IIIpKI", kwlist, &dems_obj,
                                   &iters, &min_m, &max_m, &inc_n1, &seed,
                                   &threads))
    return NULL;

  bpath_isis_demand *dems = NULL;
  size_t n_dems = 0u;
  if (!parse_demands_seq(&self->topo, dems_obj, &dems, &n_dems))
    return NULL;

  uint32_t P = self->topo.num_bidir_pairs;
  uint32_t *best_m =
      (uint32_t *)calloc(P ? (size_t)P : 1u, sizeof(uint32_t));
  if (!best_m) {
    free(dems);
    return PyErr_NoMemory();
  }

  bpath_isis_opt_config cfg = bpath_isis_opt_config_default();
  cfg.iterations = iters;
  cfg.min_metric = min_m;
  cfg.max_metric = max_m;
  cfg.include_n1_penalty = inc_n1;
  cfg.seed = (uint64_t)seed;
  cfg.num_threads = threads;

  bpath_isis_opt_result res;
  bpath_isis_status st;
  Py_BEGIN_ALLOW_THREADS
  st = bpath_isis_optimize_metrics(&self->topo, dems, n_dems, &cfg, best_m,
                                   &res);
  Py_END_ALLOW_THREADS
  free(dems);

  if (st != BPATH_ISIS_OK) {
    free(best_m);
    raise_isis_status(st);
    return NULL;
  }

  PyObject *pm = PyList_New((Py_ssize_t)P);
  for (uint32_t i = 0u; i < P; i++)
    PyList_SET_ITEM(pm, (Py_ssize_t)i,
                    PyLong_FromUnsignedLong((unsigned long)best_m[i]));
  free(best_m);

  return Py_BuildValue(
      "{s:d,s:d,s:d,s:d,s:k,s:d,s:N}", "initial_cost", res.initial_cost,
      "optimized_cost", res.optimized_cost, "initial_max_util_pct",
      res.initial_max_util_pct, "optimized_max_util_pct",
      res.optimized_max_util_pct, "accepted_moves",
      (unsigned long)res.accepted_moves, "elapsed_ms", res.elapsed_ms,
      "pair_metrics", pm);
}

static PyObject *PyIsisTopology_get_num_nodes(PyIsisTopology *self,
                                              void *Py_UNUSED(c)) {
  return PyLong_FromUnsignedLong((unsigned long)self->topo.n);
}
static PyObject *PyIsisTopology_get_num_links(PyIsisTopology *self,
                                              void *Py_UNUSED(c)) {
  return PyLong_FromUnsignedLong((unsigned long)self->topo.full_csr.m);
}
static PyObject *PyIsisTopology_get_num_pairs(PyIsisTopology *self,
                                              void *Py_UNUSED(c)) {
  return PyLong_FromUnsignedLong((unsigned long)self->topo.num_bidir_pairs);
}
static PyObject *PyIsisTopology_get_level(PyIsisTopology *self,
                                          void *Py_UNUSED(c)) {
  return PyLong_FromUnsignedLong((unsigned long)self->topo.level);
}

static PyGetSetDef PyIsisTopology_getset[] = {
    {"num_nodes", (getter)PyIsisTopology_get_num_nodes, NULL,
     "Compiled node count (including LAN pseudonodes)", NULL},
    {"num_links", (getter)PyIsisTopology_get_num_links, NULL,
     "Two-way admitted directed arc count", NULL},
    {"num_bidir_pairs", (getter)PyIsisTopology_get_num_pairs, NULL,
     "Bidirectional link pair count", NULL},
    {"level", (getter)PyIsisTopology_get_level, NULL, "IS-IS level (1 or 2)",
     NULL},
    {NULL, NULL, NULL, NULL, NULL}};

static PyMethodDef PyIsisTopology_methods[] = {
    {"nodes", (PyCFunction)PyIsisTopology_nodes, METH_NOARGS,
     "Return list of compiled IS-IS node descriptors."},
    {"links", (PyCFunction)PyIsisTopology_links, METH_NOARGS,
     "Return list of compiled two-way IS-IS directed links."},
    {"find_node", (PyCFunction)PyIsisTopology_find_node, METH_O,
     "Resolve hostname or ISO System-ID to dense vertex index."},
    {"spf_ecmp", (PyCFunction)(void (*)(void))PyIsisTopology_spf_ecmp,
     METH_VARARGS | METH_KEYWORDS,
     "Run exact GIL-free ECMP SPF / RFC 9350 Flex-Algo."},
    {"flex_algo_batch",
     (PyCFunction)(void (*)(void))PyIsisTopology_flex_algo_batch,
     METH_VARARGS | METH_KEYWORDS,
     "Evaluate multiple RFC 9350 Flex-Algo slices in parallel."},
    {"nearest_l1l2", (PyCFunction)PyIsisTopology_nearest_l1l2, METH_NOARGS,
     "Single-pass multi-source Voronoi discovery of nearest L1/L2 ATT router."},
    {"route_demands", (PyCFunction)(void (*)(void))PyIsisTopology_route_demands,
     METH_VARARGS | METH_KEYWORDS,
     "Route traffic demand matrix across exact hop-by-hop ECMP DAGs."},
    {"tilfa_audit", (PyCFunction)(void (*)(void))PyIsisTopology_tilfa_audit,
     METH_VARARGS | METH_KEYWORDS,
     "Synthesize RFC 9855 TI-LFA (SR-MPLS & SRv6 uSID) repairs & audit MSD."},
    {"failure_sweep", (PyCFunction)(void (*)(void))PyIsisTopology_failure_sweep,
     METH_VARARGS | METH_KEYWORDS,
     "Parallel lock-free N-1 / N-2 / Node / SRLG failure & congestion sweep."},
    {"optimize_metrics",
     (PyCFunction)(void (*)(void))PyIsisTopology_optimize_metrics,
     METH_VARARGS | METH_KEYWORDS,
     "Fortz-Thorup deterministic local-search IGP metric optimizer."},
    {NULL, NULL, 0, NULL}};

static PyTypeObject PyIsisTopologyType = {
    PyVarObject_HEAD_INIT(NULL, 0).tp_name = "bpath_isis._isis_ext.Topology",
    .tp_basicsize = sizeof(PyIsisTopology),
    .tp_itemsize = 0,
    .tp_dealloc = (destructor)PyIsisTopology_dealloc,
    .tp_flags = Py_TPFLAGS_DEFAULT,
    .tp_doc = "Compiled Service Provider IS-IS LSDB Topology",
    .tp_methods = PyIsisTopology_methods,
    .tp_getset = PyIsisTopology_getset,
    .tp_init = (initproc)PyIsisTopology_init,
    .tp_new = PyType_GenericNew,
};

static PyObject *mod_detected_kernel(PyObject *Py_UNUSED(s),
                                     PyObject *Py_UNUSED(a)) {
  return PyUnicode_FromString(bpath_isis_detected_kernel_str());
}

static PyObject *mod_parse_node_id(PyObject *Py_UNUSED(s), PyObject *arg) {
  const char *txt = PyUnicode_AsUTF8(arg);
  if (!txt)
    return NULL;
  bpath_isis_node_id id = 0ULL;
  bpath_isis_status st = bpath_isis_parse_node_id(txt, &id);
  if (st != BPATH_ISIS_OK) {
    raise_isis_status(st);
    return NULL;
  }
  return PyLong_FromUnsignedLongLong((unsigned long long)id);
}

static PyObject *mod_format_node_id(PyObject *Py_UNUSED(s), PyObject *arg) {
  unsigned long long v = PyLong_AsUnsignedLongLong(arg);
  if (PyErr_Occurred())
    return NULL;
  char buf[24];
  (void)bpath_isis_format_node_id((bpath_isis_node_id)v, buf, sizeof(buf));
  return PyUnicode_FromString(buf);
}

static PyObject *mod_can_leak_prefix(PyObject *Py_UNUSED(s), PyObject *args) {
  unsigned int s_lv = 2u, d_lv = 1u;
  int ud = 0;
  if (!PyArg_ParseTuple(args, "II|p", &s_lv, &d_lv, &ud))
    return NULL;
  if (bpath_isis_can_leak_prefix((uint8_t)s_lv, (uint8_t)d_lv, ud))
    Py_RETURN_TRUE;
  Py_RETURN_FALSE;
}

static PyMethodDef module_methods[] = {
    {"detected_kernel", mod_detected_kernel, METH_NOARGS,
     "Return active runtime SIMD kernel name."},
    {"parse_node_id", mod_parse_node_id, METH_O,
     "Parse ISO System-ID string into 56-bit integer."},
    {"format_node_id", mod_format_node_id, METH_O,
     "Format 56-bit ISO System-ID integer into canonical string."},
    {"can_leak_prefix", mod_can_leak_prefix, METH_VARARGS,
     "RFC 5305 Up/Down bit route-leaking loop guard."},
    {NULL, NULL, 0, NULL}};

static struct PyModuleDef isis_ext_module = {
    PyModuleDef_HEAD_INIT,
    "_isis_ext",
    "C99 + SIMD IS-IS SP Routing & TI-LFA Engine",
    -1,
    module_methods,
    NULL,
    NULL,
    NULL,
    NULL};

PyMODINIT_FUNC PyInit__isis_ext(void) {
  if (PyType_Ready(&PyIsisTopologyType) < 0)
    return NULL;
  PyObject *m = PyModule_Create(&isis_ext_module);
  if (!m)
    return NULL;
  Py_INCREF(&PyIsisTopologyType);
  if (PyModule_AddObject(m, "Topology", (PyObject *)&PyIsisTopologyType) < 0) {
    Py_DECREF(&PyIsisTopologyType);
    Py_DECREF(m);
    return NULL;
  }
  return m;
}
