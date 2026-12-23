"""Multi-vendor IS-IS LSDB & BGP-LS topology parsers for bpath-isis.

Supports zero-dependency ingestion from:
  1. BGP-LS JSON (GoBGP / ExaBGP / OpenBMP — RFC 7752, RFC 8571, RFC 9085, RFC 9514)
  2. FRRouting (`show isis database detail json` and `show isis database detail`)
  3. Juniper Junos (`show isis database extensive | display json`)
  4. Huawei VRP / NetEngine (`display isis lsdb verbose` with SRv6 & Flex-Algo)
  5. NetworkX (`nx.Graph` / `nx.DiGraph` bridge)
"""

from __future__ import annotations

import json
import re
from typing import Any

from ._isis_ext import Topology, parse_node_id

_SYSID_RE = re.compile(r"^([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})(?:[.\-]([0-9a-fA-F]{2}))?(?:-[0-9a-fA-F]{2})?$")


def _canonical_sysid_str(raw: str, host_to_sysid: dict[str, str] | None = None) -> str:
    s = raw.strip().rstrip("*")
    m = _SYSID_RE.match(s)
    if m:
        psn = m.group(2) if m.group(2) is not None else "00"
        return f"{m.group(1).lower()}.{psn.lower()}"
    # Handle hostname-formatted LSP IDs (e.g. Junos/FRR "core-pe1.00-00" or "core-pe1.01")
    hm = re.match(r"^(.+?)\.([0-9a-fA-F]{2})(?:-[0-9a-fA-F]{2})?$", s)
    if hm and host_to_sysid:
        base_host = hm.group(1)
        psn = hm.group(2).lower()
        if base_host in host_to_sysid:
            base6 = host_to_sysid[base_host][:14]
            return f"{base6}.{psn}"
    if host_to_sysid and s in host_to_sysid:
        return host_to_sysid[s]
    # Deterministic synthetic System-ID fallback from stable hash if purely symbolic
    parse_node_id(s)  # raises ValueError if invalid and unmapped
    return s


def _synth_sysid(index_1based: int, psn: int = 0) -> str:
    g2 = index_1based & 0xFFFF
    g1 = (index_1based >> 16) & 0xFFFF
    g0 = (index_1based >> 32) & 0xFFFF
    return f"{g0:04x}.{g1:04x}.{g2:04x}.{psn:02x}"


def _flex_algos_to_mask(algos: list[int] | set[int] | tuple[int, ...]) -> int:
    if not algos:
        return 0
    mask = 0
    for a in algos:
        ai = int(a)
        if 128 <= ai < 192:
            mask |= 1 << (ai - 128)
    return mask


def _parse_int_auto(val: Any, default: int = 0) -> int:
    if val is None:
        return default
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        return int(val)
    s = str(val).strip()
    if not s:
        return default
    return int(s, 0)


def _parse_bw_mbps(val: Any, default: float = 10000.0) -> float:
    if val is None:
        return default
    if isinstance(val, (int, float)):
        return float(val) if float(val) > 0 else default
    s = str(val).strip().lower()
    m = re.match(r"^([0-9.]+)\s*([kmgt]?b(?:ps|/s)?)?$", s)
    if not m:
        return default
    num = float(m.group(1))
    unit = m.group(2) or "mbps"
    if unit.startswith("k"):
        return num / 1000.0
    if unit.startswith("g"):
        return num * 1000.0
    if unit.startswith("t"):
        return num * 1_000_000.0
    return num


# ---------------------------------------------------------------------------
# 1. BGP-LS JSON Parser (GoBGP / ExaBGP / OpenBMP)
# ---------------------------------------------------------------------------

def from_bgpls_json(data: str | dict[str, Any], *, level: int = 2, **compile_kwargs: Any) -> Topology:
    """Compile an IS-IS Topology from a BGP-LS JSON dump (RFC 7752 / 8571 / 9085 / 9514)."""
    doc = json.loads(data) if isinstance(data, str) else data
    raw_nodes = doc.get("nodes", [])
    raw_links = doc.get("links", [])

    host_map: dict[str, str] = {}
    nodes: list[dict[str, Any]] = []
    for idx, rn in enumerate(raw_nodes, start=1):
        proto = str(rn.get("protocol", rn.get("protocol_id", f"ISIS_L{level}"))).upper()
        if "L1" in proto and "L2" not in proto and level == 2:
            continue
        if "L2" in proto and "L1" not in proto and level == 1:
            continue
        raw_id = str(rn.get("igp_router_id") or rn.get("sysid") or _synth_sysid(idx))
        sysid = _canonical_sysid_str(raw_id)
        hostname = rn.get("node_name") or rn.get("hostname")
        if hostname and sysid.endswith(".00"):
            host_map[str(hostname)] = sysid
        nodes.append(
            {
                "sysid": sysid,
                "hostname": hostname,
                "overload": bool(rn.get("overload_bit") or rn.get("overload", False)),
                "attached": bool(rn.get("attached_bit") or rn.get("attached", False)),
                "node_sid": _parse_int_auto(rn.get("sr_node_sid", rn.get("node_sid")), 0),
                "node_msd": _parse_int_auto(rn.get("node_msd"), 16),
                "flex_algo_mask": _flex_algos_to_mask(rn.get("flex_algos", [])),
                "srv6_locator": rn.get("srv6_locator"),
            }
        )

    links: list[dict[str, Any]] = []
    for idx, rl in enumerate(raw_links, start=1):
        proto = str(rl.get("protocol", rl.get("protocol_id", f"ISIS_L{level}"))).upper()
        if "L1" in proto and "L2" not in proto and level == 2:
            continue
        if "L2" in proto and "L1" not in proto and level == 1:
            continue
        s_raw = str(rl.get("local_igp_router_id") or rl.get("src"))
        d_raw = str(rl.get("remote_igp_router_id") or rl.get("dst"))
        srlg_val = rl.get("srlg", rl.get("srlg_id", 0))
        if isinstance(srlg_val, list):
            srlg_val = srlg_val[0] if srlg_val else 0
        links.append(
            {
                "src": _canonical_sysid_str(s_raw, host_map),
                "dst": _canonical_sysid_str(d_raw, host_map),
                "igp_metric": _parse_int_auto(rl.get("igp_metric", rl.get("metric")), 10),
                "te_metric": _parse_int_auto(rl.get("te_default_metric", rl.get("te_metric")), 0),
                "delay_us": _parse_int_auto(rl.get("unidirectional_link_delay", rl.get("delay_us")), 0),
                "capacity_mbps": _parse_bw_mbps(rl.get("max_link_bandwidth_mbps", rl.get("capacity_mbps")), 10000.0),
                "affinity_mask": _parse_int_auto(rl.get("ext_admin_group", rl.get("affinity_mask")), 0),
                "srlg_id": _parse_int_auto(srlg_val, 0),
                "adj_sid": _parse_int_auto(rl.get("adj_sid"), 0),
                "link_id": _parse_int_auto(rl.get("link_id"), idx),
                "level": level,
            }
        )

    return Topology(nodes, links, level=level, **compile_kwargs)


# ---------------------------------------------------------------------------
# 2. FRRouting (`show isis database detail json` & text — FRR 8.x / 9.x / 10.x)
# ---------------------------------------------------------------------------

def _resolve_frr_hostname_sysids(
    router_hosts: list[str],
    psn_owners: dict[str, str],  # psn_hex -> owner_hostname
    psn_members: dict[tuple[str, str], set[str]],  # (owner_host, psn_hex) -> set of sys6
    host_out_edges: dict[str, list[tuple[str, str, int]]],  # host -> [(dst_sys6, dst_psn, metric)]
    explicit_map: dict[str, str],
) -> dict[str, str]:
    """Resolve FRR dynamic hostnames (`pe1-bj.00-00`) to 6-byte ISO System-IDs (`1921.6800.1001`)
    when `extReach` advertises numeric System-IDs while `lsp.id` uses dynamic hostnames.
    """
    all_sys6: set[str] = set(explicit_map.values())
    for edges in host_out_edges.values():
        for s6, _, _ in edges:
            all_sys6.add(s6)
    for mems in psn_members.values():
        all_sys6.update(mems)

    unmapped_hosts = [h for h in router_hosts if h not in explicit_map]
    if not unmapped_hosts:
        return dict(explicit_map)

    # Synthesize fallback IDs if a single isolated router has zero neighbors
    synth_i = 1
    while len(all_sys6) < len(router_hosts):
        cand = _synth_sysid(0xF000 + synth_i, 0)[:14]
        synth_i += 1
        all_sys6.add(cand)

    result = dict(explicit_map)
    # Direct pseudonode DIS owner deduction: if host H owns H.<psn> and H.00 points to <sys6>.<psn>
    for h in list(unmapped_hosts):
        for s6, psn, _ in host_out_edges.get(h, []):
            if psn != "00" and psn_owners.get(psn) == h and (h, psn) in psn_members:
                if s6 in psn_members[(h, psn)]:
                    result[h] = s6
                    break

    remaining_hosts = [h for h in router_hosts if h not in result]
    used_sys6 = set(result.values())
    avail_sys6 = sorted(all_sys6 - used_sys6)

    # Candidate domains: a router never has a P2P self-loop, and if it attaches to LAN (owner, psn),
    # its sys6 must be in psn_members[(owner, psn)].
    domains: dict[str, list[str]] = {}
    for h in remaining_hosts:
        p2p_nbrs = {s6 for s6, psn, _ in host_out_edges.get(h, []) if psn == "00"}
        cands = []
        for s6 in avail_sys6:
            if s6 in p2p_nbrs:
                continue
            ok = True
            for nb_s6, nb_psn, _ in host_out_edges.get(h, []):
                if nb_psn != "00":
                    owner = psn_owners.get(nb_psn)
                    if owner and (owner, nb_psn) in psn_members and s6 not in psn_members[(owner, nb_psn)]:
                        ok = False
                        break
            if ok:
                cands.append(s6)
        domains[h] = cands if cands else list(avail_sys6)

    # Backtracking search with two-way P2P reciprocity & symmetric metric preference
    ordered_hosts = sorted(remaining_hosts, key=lambda x: len(domains[x]))
    p2p_set = {
        h: {s6 for s6, psn, _ in host_out_edges.get(h, []) if psn == "00"}
        for h in router_hosts
    }
    p2p_metrics = {
        h: {(s6, m) for s6, psn, m in host_out_edges.get(h, []) if psn == "00"}
        for h in router_hosts
    }

    best_assign: dict[str, str] | None = None
    best_score = -1

    def backtrack(idx: int, cur_h2s: dict[str, str], cur_s2h: dict[str, str]) -> None:
        nonlocal best_assign, best_score
        if idx == len(ordered_hosts):
            # Score symmetric link-metric matches across all P2P links
            score = 0
            for ha, sa in cur_h2s.items():
                for sb, mab in p2p_metrics.get(ha, set()):
                    hb = cur_s2h.get(sb)
                    if hb and (sa, mab) in p2p_metrics.get(hb, set()):
                        score += 1
            if score > best_score:
                best_score = score
                best_assign = dict(cur_h2s)
            return

        h = ordered_hosts[idx]
        for s6 in domains[h]:
            if s6 in cur_s2h:
                continue
            # Check two-way reciprocity with already-assigned routers
            consistent = True
            for nb_s6 in p2p_set.get(h, set()):
                nb_h = cur_s2h.get(nb_s6)
                if nb_h is not None and s6 not in p2p_set.get(nb_h, set()):
                    consistent = False
                    break
            if consistent:
                for prev_h, prev_s6 in cur_h2s.items():
                    if s6 in p2p_set.get(prev_h, set()) and prev_s6 not in p2p_set.get(h, set()):
                        consistent = False
                        break
            if not consistent:
                continue
            cur_h2s[h] = s6
            cur_s2h[s6] = h
            backtrack(idx + 1, cur_h2s, cur_s2h)
            del cur_h2s[h]
            del cur_s2h[s6]

    init_s2h = {v: k for k, v in result.items()}
    backtrack(0, dict(result), init_s2h)
    if best_assign is not None:
        return best_assign

    # Deterministic greedy fallback if LSDB is partially flooded / asymmetric one-way
    fallback = dict(result)
    taken = set(fallback.values())
    for h in ordered_hosts:
        for s6 in domains[h] + avail_sys6:
            if s6 not in taken:
                fallback[h] = s6
                taken.add(s6)
                break
    return fallback


def _split_frr_lsp_id(raw_id: str) -> tuple[str, str, bool]:
    """Return (base_id_or_host, psn_2hex, is_numeric_sysid)."""
    s = raw_id.strip().rstrip("*")
    m = _SYSID_RE.match(s)
    if m:
        return m.group(1).lower(), (m.group(2) or "00").lower(), True
    hm = re.match(r"^(.+?)\.([0-9a-fA-F]{2})(?:-[0-9a-fA-F]{2})?$", s)
    if hm:
        return hm.group(1), hm.group(2).lower(), False
    return s, "00", False


def from_frr_json(data: str | dict[str, Any], *, level: int = 2, **compile_kwargs: Any) -> Topology:
    """Compile an IS-IS Topology from FRRouting `show isis database detail json` (FRR 8/9/10+)."""
    doc = json.loads(data) if isinstance(data, str) else data
    areas = doc.get("areas", [doc]) if isinstance(doc, dict) else doc

    lsps: list[dict[str, Any]] = []
    lv_key = f"level-{level}"
    for area in areas:
        if "levels" in area and isinstance(area["levels"], list):
            for lv_obj in area["levels"]:
                if int(lv_obj.get("id", level)) == level:
                    lsps.extend(lv_obj.get("lsps", lv_obj.get("lsp", [])))
        elif lv_key in area:
            sec = area[lv_key]
            if isinstance(sec, dict):
                lsps.extend(sec.get("lsps", sec.get("lsp", [])))
            elif isinstance(sec, list):
                lsps.extend(sec)
        elif "lsps" in area or "lsp" in area:
            lsps.extend(area.get("lsps", area.get("lsp", [])))

    explicit_map: dict[str, str] = {}
    router_hosts: list[str] = []
    psn_owners: dict[str, str] = {}
    psn_members: dict[tuple[str, str], set[str]] = {}
    host_out_edges: dict[str, list[tuple[str, str, int]]] = {}

    for entry in lsps:
        hdr = entry.get("lsp", entry)
        raw_lsp = str(hdr.get("id", ""))
        base, psn, is_num = _split_frr_lsp_id(raw_lsp)
        tlv = entry.get("tlv", entry)
        hn = tlv.get("hostname") or entry.get("hostname") or (None if is_num else base)
        if is_num and hn and psn == "00":
            explicit_map[str(hn)] = base
        if not is_num:
            if psn == "00":
                if base not in router_hosts:
                    router_hosts.append(base)
            else:
                psn_owners[psn] = base

        nbrs = tlv.get("extReach", tlv.get("extended-is-reachability", tlv.get("te-is-reachability", [])))
        for nb in nbrs:
            nb_raw = str(nb.get("id", nb.get("neighbor-id", "")))
            nb_base, nb_psn, nb_is_num = _split_frr_lsp_id(nb_raw)
            if not nb_is_num and nb_psn == "00" and nb_base not in router_hosts:
                router_hosts.append(nb_base)
            metric = _parse_int_auto(nb.get("metric"), 0 if psn != "00" else 10)
            if not is_num and nb_is_num:
                if psn == "00":
                    host_out_edges.setdefault(base, []).append((nb_base, nb_psn, metric))
                else:
                    psn_members.setdefault((base, psn), set()).add(nb_base)

    host_map6 = _resolve_frr_hostname_sysids(
        router_hosts, psn_owners, psn_members, host_out_edges, explicit_map
    )
    host_map = {h: f"{s6}.00" for h, s6 in host_map6.items()}

    nodes: list[dict[str, Any]] = []
    links: list[dict[str, Any]] = []
    lid = 1
    for entry in lsps:
        hdr = entry.get("lsp", entry)
        raw_lsp = str(hdr.get("id", ""))
        base, psn, is_num = _split_frr_lsp_id(raw_lsp)
        if is_num:
            sysid = f"{base}.{psn}"
        else:
            sysid = f"{host_map6[base]}.{psn}"

        tlv = entry.get("tlv", entry)
        hn = tlv.get("hostname") or entry.get("hostname")
        if not hn and not is_num and psn == "00":
            hn = base

        att = bool(hdr.get("att") or hdr.get("attached", False))
        ol = bool(hdr.get("ol") or hdr.get("overload", False))
        att_p_ol = entry.get("attPOl") or hdr.get("attPOl")
        if isinstance(att_p_ol, str) and "/" in att_p_ol:
            parts = att_p_ol.split("/")
            if len(parts) == 3:
                att = att or (_parse_int_auto(parts[0], 0) != 0)
                ol = ol or (_parse_int_auto(parts[2], 0) != 0)

        rcap = tlv.get("router-capability", entry.get("routerCapability", {}))
        srgb_base = _parse_int_auto(entry.get("segmentRoutingGb", {}).get("globalBlockBase"), 16000)
        node_sid = _parse_int_auto(tlv.get("node-sid", rcap.get("node-sid")), 0)
        if node_sid == 0:
            for ipr in entry.get("extIpReach", tlv.get("extIpReach", [])):
                sr_list = ipr.get("subtlvs", {}).get("sr", [])
                if sr_list and isinstance(sr_list, list):
                    idx_val = sr_list[0].get("index")
                    if idx_val is not None:
                        node_sid = srgb_base + int(idx_val)
                        break

        msd = _parse_int_auto(
            entry.get("msd", rcap.get("node-msd", tlv.get("node-msd"))),
            16,
        )
        nodes.append(
            {
                "sysid": sysid,
                "hostname": str(hn) if (hn and psn == "00") else None,
                "overload": ol,
                "attached": att,
                "node_sid": node_sid,
                "node_msd": msd,
                "flex_algo_mask": _flex_algos_to_mask(
                    rcap.get("flex-algos", tlv.get("flex-algos", []))
                ),
                "srv6_locator": tlv.get("srv6-locator", entry.get("srv6Locator")),
            }
        )

        nbrs = tlv.get("extReach", tlv.get("extended-is-reachability", tlv.get("te-is-reachability", [])))
        for nb in nbrs:
            nb_raw = str(nb.get("id", nb.get("neighbor-id")))
            nb_base, nb_psn, nb_is_num = _split_frr_lsp_id(nb_raw)
            nb_id = f"{nb_base}.{nb_psn}" if nb_is_num else f"{host_map6[nb_base]}.{nb_psn}"

            raw_asid = nb.get("adj-sid", nb.get("adjSid", 0))
            if isinstance(raw_asid, list):
                asid = _parse_int_auto(raw_asid[0].get("sid") if raw_asid else 0, 0)
            else:
                asid = _parse_int_auto(raw_asid, 0)

            default_m = 0 if psn != "00" else 10
            links.append(
                {
                    "src": sysid,
                    "dst": nb_id,
                    "igp_metric": _parse_int_auto(nb.get("metric"), default_m),
                    "te_metric": _parse_int_auto(nb.get("te-default-metric", nb.get("teMetric")), 0),
                    "delay_us": _parse_int_auto(
                        nb.get("unidirectional-link-delay", nb.get("delay-us", nb.get("delay"))),
                        0,
                    ),
                    "capacity_mbps": _parse_bw_mbps(nb.get("max-link-bw", nb.get("capacity-mbps")), 10000.0),
                    "affinity_mask": _parse_int_auto(
                        nb.get("ext-admin-group", nb.get("admin-group", nb.get("extAdminGroup"))),
                        0,
                    ),
                    "srlg_id": _parse_int_auto(nb.get("srlg"), 0),
                    "adj_sid": asid,
                    "link_id": lid,
                    "level": level,
                }
            )
            lid += 1

    return Topology(nodes, links, level=level, **compile_kwargs)


def from_frr_text(text: str, *, level: int = 2, **compile_kwargs: Any) -> Topology:
    """Compile an IS-IS Topology from FRRouting `show isis database detail` text output."""
    lsp_hdr_re = re.compile(
        r"^(\S+\.[0-9a-fA-F]{2}-[0-9a-fA-F]{2})(?:\s*\*|\*)?\s+(?:\d+\s+)?0x[0-9a-fA-F]+\s+0x[0-9a-fA-F]+\s+\d+(?:\s+\d+)?\s+(\d+)/(\d+)/(\d+)"
    )
    raw_entries: list[dict[str, Any]] = []
    cur_level = level
    cur_ent: dict[str, Any] | None = None
    cur_link: dict[str, Any] | None = None

    for raw_line in text.splitlines():
        s = raw_line.strip()
        if not s:
            continue
        if "Level-1 link-state database" in s:
            cur_level = 1
            cur_ent = None
            cur_link = None
            continue
        if "Level-2 link-state database" in s:
            cur_level = 2
            cur_ent = None
            cur_link = None
            continue
        if cur_level != level:
            continue

        mh = lsp_hdr_re.match(s)
        if mh:
            cur_link = None
            cur_ent = {
                "lsp": {"id": mh.group(1)},
                "attPOl": f"{mh.group(2)}/{mh.group(3)}/{mh.group(4)}",
                "extReach": [],
            }
            raw_entries.append(cur_ent)
            continue

        if cur_ent is None:
            continue

        if s.startswith("Hostname:"):
            cur_ent["hostname"] = s.split(":", 1)[1].strip()
        elif s.startswith("Node-MSD:") or s.startswith("MSD:"):
            cur_ent["msd"] = _parse_int_auto(s.split(":", 1)[1], 16)
        elif s.startswith("SRv6 Locator:"):
            loc = s.split(":", 1)[1].strip().split()[0].split("/")[0]
            cur_ent["srv6Locator"] = loc
        elif s.startswith("Extended Reachability:"):
            m_nb = re.search(r"Extended Reachability:\s+(\S+)\s+\(Metric:\s*(\d+)\)", s)
            if m_nb:
                cur_link = {
                    "id": m_nb.group(1),
                    "metric": int(m_nb.group(2)),
                }
                cur_ent["extReach"].append(cur_link)
        elif cur_link is not None:
            if s.startswith("Unidirectional Link Delay:"):
                m_d = re.search(r"(\d+)", s)
                if m_d:
                    cur_link["delay"] = int(m_d.group(1))
            elif s.startswith("Admin Group:") or s.startswith("Ext Admin Group:"):
                cur_link["extAdminGroup"] = _parse_int_auto(s.split(":", 1)[1])
            elif "Adj-SID" in s:
                m_a = re.search(r"(?:label|value|sid|Adj-SID:?)\s*[:=]?\s*(\d+)", s, re.IGNORECASE)
                if m_a:
                    cur_link["adj-sid"] = int(m_a.group(1))

    return from_frr_json({"areas": [{"levels": [{"id": level, "lsps": raw_entries}]}]}, level=level, **compile_kwargs)


# ---------------------------------------------------------------------------
# 3. Juniper Junos (`show isis database extensive | display json`)
# ---------------------------------------------------------------------------

def _jdata(obj: Any, key: str, default: Any = None) -> Any:
    if not isinstance(obj, dict) or key not in obj:
        return default
    v = obj[key]
    if isinstance(v, list) and len(v) == 1 and isinstance(v[0], dict) and "data" in v[0]:
        return v[0]["data"]
    if isinstance(v, dict) and "data" in v:
        return v["data"]
    return v


def from_junos_json(data: str | dict[str, Any], *, level: int = 2, **compile_kwargs: Any) -> Topology:
    """Compile an IS-IS Topology from Juniper Junos `show isis database extensive | display json`."""
    doc = json.loads(data) if isinstance(data, str) else data
    info = doc.get("isis-database-information", [doc])
    if isinstance(info, dict):
        info = [info]

    dbs: list[dict[str, Any]] = []
    for item in info:
        dlist = item.get("isis-database", [])
        if isinstance(dlist, dict):
            dlist = [dlist]
        dbs.extend(dlist)

    entries: list[dict[str, Any]] = []
    for db in dbs:
        lv = _parse_int_auto(_jdata(db, "level"), level)
        if lv != level:
            continue
        elist = db.get("isis-database-entry", [])
        if isinstance(elist, dict):
            elist = [elist]
        entries.extend(elist)

    # First pass: collect explicit System-IDs and dynamic hostnames
    host_map: dict[str, str] = {}
    synth_counter = 1
    entry_sysids: list[str] = []
    for ent in entries:
        raw_lsp = str(_jdata(ent, "lsp-id", ""))
        tlv = ent.get("isis-tlv", [{}])
        if isinstance(tlv, list):
            tlv = tlv[0] if tlv else {}
        explicit_sys = _jdata(ent, "system-id") or _jdata(tlv, "system-id")
        hn = _jdata(tlv, "hostname") or _jdata(ent, "hostname")

        if explicit_sys:
            psn_m = re.search(r"\.([0-9a-fA-F]{2})(?:-[0-9a-fA-F]{2})?$", raw_lsp)
            psn = psn_m.group(1) if psn_m else "00"
            base6 = _canonical_sysid_str(str(explicit_sys))[:14]
            sysid = f"{base6}.{psn.lower()}"
        elif _SYSID_RE.match(raw_lsp.rstrip("*")):
            sysid = _canonical_sysid_str(raw_lsp)
        else:
            hm = re.match(r"^(.+?)\.([0-9a-fA-F]{2})(?:-[0-9a-fA-F]{2})?$", raw_lsp)
            base_host = hm.group(1) if hm else raw_lsp
            psn = hm.group(2).lower() if hm else "00"
            if base_host not in host_map:
                host_map[base_host] = _synth_sysid(synth_counter, 0)
                synth_counter += 1
            if not hn and psn == "00":
                hn = base_host
            sysid = f"{host_map[base_host][:14]}.{psn}"

        if hn and sysid.endswith(".00"):
            host_map[str(hn)] = sysid
        entry_sysids.append(sysid)

    nodes: list[dict[str, Any]] = []
    links: list[dict[str, Any]] = []
    lid = 1
    for ent, sysid in zip(entries, entry_sysids):
        tlv = ent.get("isis-tlv", [{}])
        if isinstance(tlv, list):
            tlv = tlv[0] if tlv else {}
        hn = _jdata(tlv, "hostname") or _jdata(ent, "hostname")
        if not hn and sysid.endswith(".00"):
            raw_lsp = str(_jdata(ent, "lsp-id", ""))
            hm = re.match(r"^(.+?)\.[0-9a-fA-F]{2}", raw_lsp)
            if hm and not _SYSID_RE.match(raw_lsp):
                hn = hm.group(1)
        attrs = str(_jdata(ent, "lsp-attributes", ""))
        ol = ("Overload" in attrs) or bool(_jdata(ent, "overload", False))
        att = ("Attached" in attrs) or bool(_jdata(ent, "attached", False))

        nodes.append(
            {
                "sysid": sysid,
                "hostname": str(hn) if hn else None,
                "overload": ol,
                "attached": att,
                "node_sid": _parse_int_auto(_jdata(tlv, "node-sid"), 0),
                "node_msd": _parse_int_auto(_jdata(tlv, "node-msd"), 16),
                "flex_algo_mask": _flex_algos_to_mask(tlv.get("flex-algos", [])),
                "srv6_locator": _jdata(tlv, "srv6-locator"),
            }
        )

        nbrs = ent.get("is-neighbor", tlv.get("is-neighbor", []))
        if isinstance(nbrs, dict):
            nbrs = [nbrs]
        for nb in nbrs:
            nb_raw = str(_jdata(nb, "is-neighbor-id", _jdata(nb, "id", "")))
            if not _SYSID_RE.match(nb_raw):
                hm = re.match(r"^(.+?)\.([0-9a-fA-F]{2})$", nb_raw)
                if hm and hm.group(1) not in host_map:
                    host_map[hm.group(1)] = _synth_sysid(synth_counter, 0)
                    synth_counter += 1
            nb_sys = _canonical_sysid_str(nb_raw, host_map)
            links.append(
                {
                    "src": sysid,
                    "dst": nb_sys,
                    "igp_metric": _parse_int_auto(_jdata(nb, "metric"), 10),
                    "te_metric": _parse_int_auto(_jdata(nb, "te-metric"), 0),
                    "delay_us": _parse_int_auto(_jdata(nb, "link-delay"), 0),
                    "capacity_mbps": _parse_bw_mbps(_jdata(nb, "maximum-bandwidth"), 10000.0),
                    "affinity_mask": _parse_int_auto(_jdata(nb, "admin-group"), 0),
                    "srlg_id": _parse_int_auto(_jdata(nb, "srlg"), 0),
                    "adj_sid": _parse_int_auto(_jdata(nb, "adj-sid"), 0),
                    "link_id": lid,
                    "level": level,
                }
            )
            lid += 1

    return Topology(nodes, links, level=level, **compile_kwargs)


# ---------------------------------------------------------------------------
# 4. Huawei VRP / NetEngine (`display isis lsdb verbose`)
# ---------------------------------------------------------------------------

def from_huawei_vrp(text: str, *, level: int = 2, **compile_kwargs: Any) -> Topology:
    """Compile an IS-IS Topology from Huawei VRP `display isis lsdb verbose` output."""
    vrp_lsp_re = re.compile(
        r"^([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{2}-[0-9a-fA-F]{2})\*?\s+0x[0-9a-fA-F]+\s+0x[0-9a-fA-F]+\s+\d+\s+\d+\s+(\d+)/(\d+)/(\d+)"
    )
    vrp_nbr_re = re.compile(
        r"^NBR\s+ID\s*:\s*([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{2})\s+Cost\s*:\s*(\d+)",
        re.IGNORECASE,
    )

    nodes_by_id: dict[str, dict[str, Any]] = {}
    links: list[dict[str, Any]] = []
    cur_level = level
    cur_sysid: str | None = None
    cur_link: dict[str, Any] | None = None
    lid = 1

    for raw_line in text.splitlines():
        s = raw_line.strip()
        if not s:
            continue
        m_lv = re.search(r"Level-(\d)\s+Link\s+State\s+Database", s, re.IGNORECASE)
        if m_lv:
            cur_level = int(m_lv.group(1))
            cur_sysid = None
            cur_link = None
            continue
        if cur_level != level:
            continue

        mh = vrp_lsp_re.match(s)
        if mh:
            cur_link = None
            cur_sysid = _canonical_sysid_str(mh.group(1))
            att = int(mh.group(2)) != 0
            ol = int(mh.group(4)) != 0
            nd = nodes_by_id.setdefault(
                cur_sysid,
                {
                    "sysid": cur_sysid,
                    "overload": ol,
                    "attached": att,
                    "node_msd": 16,
                    "flex_algos": [],
                },
            )
            nd["overload"] = nd["overload"] or ol
            nd["attached"] = nd["attached"] or att
            continue

        if cur_sysid is None:
            continue

        nd = nodes_by_id[cur_sysid]
        if s.upper().startswith("HOSTNAME"):
            nd["hostname"] = s.split(":", 1)[1].strip()
            cur_link = None
        elif s.upper().startswith("NODE-MSD"):
            nd["node_msd"] = _parse_int_auto(s.split(":", 1)[1], 16)
        elif s.upper().startswith("FLEX-ALGO"):
            nums = [int(x) for x in re.findall(r"\d+", s.split(":", 1)[1])]
            nd["flex_algos"].extend(nums)
        elif s.upper().startswith("SRV6 LOCATOR"):
            rhs = s.split(":", 1)[1].strip()
            loc_tok = rhs.split()[0].split("/")[0]
            nd["srv6_locator"] = loc_tok
        elif s.upper().startswith("PREFIX-SID"):
            m_ps = re.search(r"(?:Index/Label|SID|Label)\s*:\s*(\d+)", s, re.IGNORECASE)
            if m_ps and not nd.get("node_sid"):
                nd["node_sid"] = int(m_ps.group(1))
        else:
            mn = vrp_nbr_re.match(s)
            if mn:
                cur_link = {
                    "src": cur_sysid,
                    "dst": _canonical_sysid_str(mn.group(1)),
                    "igp_metric": int(mn.group(2)),
                    "link_id": lid,
                    "level": level,
                }
                lid += 1
                links.append(cur_link)
            elif cur_link is not None:
                su = s.upper()
                if su.startswith("TE METRIC"):
                    cur_link["te_metric"] = _parse_int_auto(s.split(":", 1)[1], 0)
                elif su.startswith("LINK DELAY"):
                    m_d = re.search(r"(\d+)", s.split(":", 1)[1])
                    if m_d:
                        cur_link["delay_us"] = int(m_d.group(1))
                elif su.startswith("MAX BW") or su.startswith("MAX BANDWIDTH"):
                    cur_link["capacity_mbps"] = _parse_bw_mbps(s.split(":", 1)[1], 10000.0)
                elif su.startswith("ADMIN GROUP") or su.startswith("EXT ADMIN GROUP"):
                    cur_link["affinity_mask"] = _parse_int_auto(s.split(":", 1)[1], 0)
                elif su.startswith("SRLG"):
                    m_s = re.search(r"(\d+)", s.split(":", 1)[1])
                    if m_s:
                        cur_link["srlg_id"] = int(m_s.group(1))
                elif su.startswith("ADJ-SID"):
                    m_a = re.search(r"(\d+)", s.split(":", 1)[1])
                    if m_a:
                        cur_link["adj_sid"] = int(m_a.group(1))

    final_nodes = []
    for nd in nodes_by_id.values():
        fa = nd.pop("flex_algos", [])
        nd["flex_algo_mask"] = _flex_algos_to_mask(fa)
        final_nodes.append(nd)

    return Topology(final_nodes, links, level=level, **compile_kwargs)


# ---------------------------------------------------------------------------
# 5. NetworkX Bridge (`from_networkx` / `to_networkx`)
# ---------------------------------------------------------------------------

def from_networkx(
    G: Any,
    *,
    weight: str = "weight",
    level: int = 2,
    default_capacity_mbps: float = 10000.0,
    **compile_kwargs: Any,
) -> Topology:
    """Compile a NetworkX Graph or DiGraph into a GIL-free `bpath_isis.Topology`."""
    is_directed = G.is_directed()
    node_to_sysid: dict[Any, str] = {}
    nodes: list[dict[str, Any]] = []

    for idx, (n, attrs) in enumerate(G.nodes(data=True), start=1):
        psn = int(attrs.get("psn", 1 if attrs.get("is_pseudonode") else 0))
        sysid = str(attrs.get("sysid") or _synth_sysid(idx, psn=psn))
        node_to_sysid[n] = sysid
        nodes.append(
            {
                "sysid": sysid,
                "hostname": str(attrs.get("hostname", n)),
                "overload": bool(attrs.get("overload", False)),
                "attached": bool(attrs.get("attached", False)),
                "node_sid": int(attrs.get("node_sid", 16000 + idx)),
                "node_msd": int(attrs.get("node_msd", 16)),
                "flex_algo_mask": _flex_algos_to_mask(attrs.get("flex_algos", [])),
                "srv6_locator": attrs.get("srv6_locator"),
            }
        )

    links: list[dict[str, Any]] = []
    lid = 1
    for u, v, attrs in G.edges(data=True):
        w = int(round(float(attrs.get("igp_metric", attrs.get(weight, 10)))))
        rec = {
            "src": node_to_sysid[u],
            "dst": node_to_sysid[v],
            "igp_metric": w,
            "te_metric": int(attrs.get("te_metric", 0)),
            "delay_us": int(attrs.get("delay_us", 0)),
            "capacity_mbps": float(attrs.get("capacity_mbps", default_capacity_mbps)),
            "affinity_mask": int(attrs.get("affinity_mask", 0)),
            "srlg_id": int(attrs.get("srlg_id", 0)),
            "adj_sid": int(attrs.get("adj_sid", 0)),
            "link_id": lid,
            "level": level,
        }
        lid += 1
        links.append(rec)
        if not is_directed:
            rev = dict(rec)
            rev["src"] = node_to_sysid[v]
            rev["dst"] = node_to_sysid[u]
            rev["link_id"] = lid
            lid += 1
            links.append(rev)

    return Topology(nodes, links, level=level, **compile_kwargs)


def to_networkx(topo: Topology) -> Any:
    """Export a compiled `bpath_isis.Topology` into a `networkx.MultiDiGraph`."""
    import networkx as nx

    G = nx.MultiDiGraph()
    for nd in topo.nodes():
        G.add_node(nd["hostname"], **nd)
    for lk in topo.links():
        G.add_edge(lk["src_name"], lk["dst_name"], key=lk["arc_index"], **lk)
    return G
