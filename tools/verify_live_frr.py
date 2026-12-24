#!/usr/bin/env python3
"""Verify 30/30 live FRRouting `isisd` route and ECMP parity against bpath-isis."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import bpath_isis

LAB_DIR = Path(__file__).resolve().parents[1] / "labs" / "containerlab"
CLAB_FILE = LAB_DIR / "isis-sp-backbone.clab.yml"
FRR_IMAGE = "quay.io/frrouting/frr:10.2.1"

ROUTERS: dict[str, dict[str, Any]] = {
    "pe1-bj": {
        "loopback": "10.255.0.1/32",
        "nets": ["lan1", "p2p_14", "p2p_16"],
    },
    "p1-sh": {
        "loopback": "10.255.0.2/32",
        "nets": ["lan1", "p2p_25"],
    },
    "p2-gz": {
        "loopback": "10.255.0.3/32",
        "nets": ["lan1", "p2p_35"],
    },
    "p3-cd-ol": {
        "loopback": "10.255.0.4/32",
        "nets": ["p2p_14", "p2p_45"],
    },
    "pe2-sz": {
        "loopback": "10.255.0.5/32",
        "nets": ["p2p_25", "p2p_35", "p2p_45", "p2p_56"],
    },
    "p4-wh": {
        "loopback": "10.255.0.6/32",
        "nets": ["p2p_16", "p2p_56"],
    },
}

P2P_LINKS: list[tuple[str, str, str, str]] = [
    ("pe1-bj", "eth2", "p3-cd-ol", "eth1"),
    ("pe1-bj", "eth3", "p4-wh", "eth1"),
    ("p1-sh", "eth2", "pe2-sz", "eth1"),
    ("p2-gz", "eth2", "pe2-sz", "eth2"),
    ("p3-cd-ol", "eth2", "pe2-sz", "eth3"),
    ("pe2-sz", "eth4", "p4-wh", "eth2"),
]

LAN1_PORTS: list[tuple[str, str]] = [
    ("pe1-bj", "eth1"),
    ("p1-sh", "eth1"),
    ("p2-gz", "eth1"),
]

IP_TO_ROUTER: dict[str, str] = {
    "10.0.10.1": "pe1-bj",
    "10.0.10.2": "p1-sh",
    "10.0.10.3": "p2-gz",
    "10.0.14.1": "pe1-bj",
    "10.0.14.2": "p3-cd-ol",
    "10.0.16.1": "pe1-bj",
    "10.0.16.2": "p4-wh",
    "10.0.25.1": "p1-sh",
    "10.0.25.2": "pe2-sz",
    "10.0.35.1": "p2-gz",
    "10.0.35.2": "pe2-sz",
    "10.0.45.1": "p3-cd-ol",
    "10.0.45.2": "pe2-sz",
    "10.0.56.1": "pe2-sz",
    "10.0.56.2": "p4-wh",
}

DOCKER_NETS = ["mgmt", "lan1", "p2p_14", "p2p_16", "p2p_25", "p2p_35", "p2p_45", "p2p_56"]
HOST_BR_LAN1 = "bp_isis_lan1"


def _run(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=check, text=True, capture_output=True)


def _priv_ip_prefix() -> list[str] | None:
    if os.geteuid() == 0 and shutil.which("ip"):
        return ["ip"]
    if shutil.which("sudo") and shutil.which("ip"):
        probe = _run(["sudo", "-n", "ip", "link", "show", "lo"], check=False)
        if probe.returncode == 0:
            return ["sudo", "-n", "ip"]
    return None


def _container_name(driver: str, router: str) -> str:
    if driver == "clab":
        return f"clab-isis-sp-backbone-{router}"
    return f"bpath-isis-lab-{router}"


def _vtysh(cname: str, vty_cmd: str) -> str:
    return _run(["docker", "exec", cname, "vtysh", "-c", vty_cmd]).stdout


def _docker_cleanup() -> None:
    for r in ROUTERS:
        _run(["docker", "rm", "-f", f"bpath-isis-lab-{r}"], check=False)
    ip_cmd = _priv_ip_prefix()
    if ip_cmd is not None:
        _run([*ip_cmd, "link", "del", HOST_BR_LAN1], check=False)
    for net in DOCKER_NETS:
        _run(["docker", "network", "rm", f"bpath_isis_{net}"], check=False)


def _docker_deploy_veth(ip_cmd: list[str]) -> None:
    print(f"[docker+veth] Creating pure Layer-2 veth topology & 6 FRR ({FRR_IMAGE}) routers...")
    daemons_cfg = str((LAB_DIR / "configs" / "daemons").resolve())
    wait_and_boot = (
        "while [ ! -f /tmp/nics_ready ]; do sleep 0.05; done; "
        "mkdir -p /etc/frr; "
        "cp /mnt/daemons /etc/frr/daemons; "
        "cp /mnt/frr.conf /etc/frr/frr.conf; "
        "chown -R frr:frr /etc/frr; "
        "chmod 640 /etc/frr/daemons /etc/frr/frr.conf; "
        "exec /usr/lib/frr/docker-start"
    )

    pids: dict[str, str] = {}
    for r in ROUTERS:
        cname = f"bpath-isis-lab-{r}"
        frr_cfg = str((LAB_DIR / "configs" / r / "frr.conf").resolve())
        _run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                cname,
                "--hostname",
                r,
                "--privileged",
                "--network",
                "none",
                "-v",
                f"{daemons_cfg}:/mnt/daemons:ro",
                "-v",
                f"{frr_cfg}:/mnt/frr.conf:ro",
                "--entrypoint",
                "/bin/sh",
                FRR_IMAGE,
                "-c",
                wait_and_boot,
            ]
        )
        pid = _run(["docker", "inspect", "-f", "{{.State.Pid}}", cname]).stdout.strip()
        pids[r] = pid

    # Pure L2 bridge avoids br_netfilter dropping ISO CLNS 0xFEFE frames.
    _run([*ip_cmd, "link", "add", HOST_BR_LAN1, "type", "bridge", "mcast_snooping", "0"])
    _run([*ip_cmd, "link", "set", HOST_BR_LAN1, "up"])
    if os.geteuid() != 0:
        _run(["sudo", "-n", "sysctl", "-w", "net.bridge.bridge-nf-call-iptables=0"], check=False)

    for idx, (r, ifname) in enumerate(LAN1_PORTS):
        h_if = f"bpl1_{idx}h"
        c_if = f"bpl1_{idx}c"
        _run([*ip_cmd, "link", "add", h_if, "type", "veth", "peer", "name", c_if])
        _run([*ip_cmd, "link", "set", h_if, "master", HOST_BR_LAN1])
        _run([*ip_cmd, "link", "set", h_if, "up"])
        _run([*ip_cmd, "link", "set", c_if, "netns", pids[r]])
        cname = f"bpath-isis-lab-{r}"
        _run(["docker", "exec", cname, "ip", "link", "set", c_if, "name", ifname])
        _run(["docker", "exec", cname, "ip", "link", "set", ifname, "up"])

    for idx, (ra, ifa, rb, ifb) in enumerate(P2P_LINKS):
        va = f"bpp_{idx}a"
        vb = f"bpp_{idx}b"
        _run([*ip_cmd, "link", "add", va, "type", "veth", "peer", "name", vb])
        _run([*ip_cmd, "link", "set", va, "netns", pids[ra]])
        _run([*ip_cmd, "link", "set", vb, "netns", pids[rb]])
        ca = f"bpath-isis-lab-{ra}"
        cb = f"bpath-isis-lab-{rb}"
        _run(["docker", "exec", ca, "ip", "link", "set", va, "name", ifa])
        _run(["docker", "exec", ca, "ip", "link", "set", ifa, "up"])
        _run(["docker", "exec", cb, "ip", "link", "set", vb, "name", ifb])
        _run(["docker", "exec", cb, "ip", "link", "set", ifb, "up"])

    for r in ROUTERS:
        _run(["docker", "exec", f"bpath-isis-lab-{r}", "touch", "/tmp/nics_ready"])


def _docker_deploy_bridges() -> None:
    print(f"[docker] Creating hot-plugged bridge networks & 6 FRR ({FRR_IMAGE}) routers...")
    for net in DOCKER_NETS:
        _run(["docker", "network", "create", "--driver", "bridge", f"bpath_isis_{net}"])

    daemons_cfg = str((LAB_DIR / "configs" / "daemons").resolve())
    wait_and_boot = (
        "while [ ! -f /tmp/nics_ready ]; do sleep 0.05; done; "
        "for dev in eth1 eth2 eth3 eth4; do "
        "if ip link show \"$dev\" >/dev/null 2>&1; then ip addr flush dev \"$dev\"; ip link set \"$dev\" up; fi; "
        "done; "
        "mkdir -p /etc/frr; "
        "cp /mnt/daemons /etc/frr/daemons; "
        "cp /mnt/frr.conf /etc/frr/frr.conf; "
        "chown -R frr:frr /etc/frr; "
        "chmod 640 /etc/frr/daemons /etc/frr/frr.conf; "
        "exec /usr/lib/frr/docker-start"
    )

    for r, spec in ROUTERS.items():
        cname = f"bpath-isis-lab-{r}"
        frr_cfg = str((LAB_DIR / "configs" / r / "frr.conf").resolve())
        _run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                cname,
                "--hostname",
                r,
                "--privileged",
                "--network",
                "bpath_isis_mgmt",
                "-v",
                f"{daemons_cfg}:/mnt/daemons:ro",
                "-v",
                f"{frr_cfg}:/mnt/frr.conf:ro",
                "--entrypoint",
                "/bin/sh",
                FRR_IMAGE,
                "-c",
                wait_and_boot,
            ]
        )
        # Hot-plug data nets onto running container to preserve eth1..ethN order.
        for net in spec["nets"]:
            _run(["docker", "network", "connect", f"bpath_isis_{net}", cname])
        _run(["docker", "exec", cname, "touch", "/tmp/nics_ready"])


def _docker_deploy() -> None:
    _docker_cleanup()
    ip_cmd = _priv_ip_prefix()
    if ip_cmd is not None:
        _docker_deploy_veth(ip_cmd)
    else:
        _docker_deploy_bridges()


def _router_lsdb_state(cname: str) -> tuple[tuple[tuple[str, str, str], ...], int] | None:
    try:
        out = _vtysh(cname, "show isis database detail json")
        db = json.loads(out) if out.strip() else {}
    except Exception:
        return None
    lsps = [
        entry
        for area in db.get("areas", [])
        for lvl in area.get("levels", [])
        if lvl.get("id") == 2
        for entry in lvl.get("lsps", [])
    ]
    fingerprint = tuple(
        sorted(
            (
                str(e.get("lsp", {}).get("id", "")),
                str(e.get("seqNumber", "")),
                str(e.get("chksum", "")),
            )
            for e in lsps
        )
    )
    ext_reach_total = sum(len(e.get("extReach", [])) for e in lsps)
    return fingerprint, ext_reach_total


def _wait_for_isis_convergence(driver: str, timeout_s: float = 60.0) -> None:
    print("[isisd] Waiting for all 6 routers + DIS pseudonode LSPs & 30 loopback routes to converge...")
    deadline = time.monotonic() + timeout_s
    last_snapshot: tuple[Any, ...] | None = None
    while time.monotonic() < deadline:
        lsdb_fps: list[tuple[tuple[str, str, str], ...]] = []
        rib_snapshot: list[tuple[str, str, int, tuple[str, ...]]] = []
        all_ready = True

        for src in ROUTERS:
            cname = _container_name(driver, src)
            lsdb_state = _router_lsdb_state(cname)
            if lsdb_state is None:
                all_ready = False
                break
            fp, ext_reach = lsdb_state
            # Require all 6 router LSPs + 1 broadcast DIS pseudonode LSP (18 two-way arcs).
            if len(fp) != 7 or ext_reach < 18:
                all_ready = False
                break
            lsdb_fps.append(fp)

            try:
                out = _vtysh(cname, "show ip route isis json")
                rib = json.loads(out) if out.strip() else {}
            except Exception:
                all_ready = False
                break
            for dst, spec in ROUTERS.items():
                if dst == src:
                    continue
                pfx = spec["loopback"]
                if pfx not in rib or not rib[pfx]:
                    all_ready = False
                    break
                entry = rib[pfx][0]
                nhs = tuple(
                    sorted(
                        nh["ip"]
                        for nh in entry.get("nexthops", [])
                        if nh.get("active", True) and "ip" in nh
                    )
                )
                rib_snapshot.append((src, dst, int(entry["metric"]), nhs))
            if not all_ready:
                break

        # Require identical LSDB across all 6 routers and a stable RIB across two polls (> spf-interval).
        if all_ready and len(set(lsdb_fps)) == 1:
            snapshot = (lsdb_fps[0], tuple(rib_snapshot))
            if snapshot == last_snapshot:
                return
            last_snapshot = snapshot
            time.sleep(2.0)
        else:
            last_snapshot = None
            time.sleep(1.0)

    for src in ROUTERS:
        cname = _container_name(driver, src)
        nbr = _run(["docker", "exec", cname, "vtysh", "-c", "show isis neighbor"], check=False).stdout
        nics = _run(["docker", "exec", cname, "ip", "-br", "addr"], check=False).stdout
        print(f"--- DIAG {src} ---\n{nics}\n{nbr}", file=sys.stderr)
    raise RuntimeError("Timed out waiting for live FRR isisd convergence")


def verify_parity(driver: str, save_fixture: Path | None = None) -> None:
    pe1_c = _container_name(driver, "pe1-bj")
    lsdb_json_raw = _vtysh(pe1_c, "show isis database detail json")
    lsdb_text_raw = _vtysh(pe1_c, "show isis database detail")

    if save_fixture is not None:
        save_fixture.parent.mkdir(parents=True, exist_ok=True)
        save_fixture.write_text(lsdb_json_raw, encoding="utf-8")
        print(f"[fixture] Saved live FRR 10.2.1 LSDB JSON -> {save_fixture}")

    topo_json = bpath_isis.from_frr_json(lsdb_json_raw, level=2)
    topo_text = bpath_isis.from_frr_text(lsdb_text_raw, level=2)

    print(
        f"[bpath-isis] Compiled live FRR LSDB: {topo_json.num_nodes} nodes "
        f"(6 routers + 1 broadcast DIS pseudonode), {topo_json.num_links} two-way arcs"
    )
    assert topo_json.num_nodes == 7, f"expected 7 nodes (6 routers + 1 DIS PSN), got {topo_json.num_nodes}"
    assert topo_text.num_nodes == 7, f"text parser expected 7 nodes, got {topo_text.num_nodes}"

    checked_pairs = 0
    for src in ROUTERS:
        cname = _container_name(driver, src)
        rib = json.loads(_vtysh(cname, "show ip route isis json"))
        bp_spf = topo_json.spf_ecmp(src)
        bp_txt_spf = topo_text.spf_ecmp(src)

        for dst, spec in ROUTERS.items():
            if dst == src:
                continue
            pfx = spec["loopback"]
            assert pfx in rib, f"missing {pfx} in {src} live FRR RIB"
            route_entry = rib[pfx][0]
            frr_metric = int(route_entry["metric"])
            frr_nhs = sorted(
                {
                    IP_TO_ROUTER[nh["ip"]]
                    for nh in route_entry["nexthops"]
                    if nh.get("active", True) and "ip" in nh
                }
            )

            bp_dist = bp_spf["distances"][dst]
            bp_nhs = sorted(bp_spf["next_hops"][dst])

            lo_offset = frr_metric - bp_dist
            assert lo_offset in (0, 10), (
                f"Metric mismatch {src} -> {dst}: FRR RIB={frr_metric}, bpath_isis={bp_dist}"
            )
            assert bp_nhs == frr_nhs, (
                f"ECMP next-hop mismatch {src} -> {dst}: FRR={frr_nhs} vs bpath_isis={bp_nhs}"
            )
            assert bp_txt_spf["distances"][dst] == bp_dist
            assert sorted(bp_txt_spf["next_hops"][dst]) == bp_nhs
            checked_pairs += 1

    pe1_spf = topo_json.spf_ecmp("pe1-bj")
    assert pe1_spf["distances"]["p3-cd-ol"] == 5
    assert pe1_spf["distances"]["pe2-sz"] == 30
    assert sorted(pe1_spf["next_hops"]["pe2-sz"]) == ["p1-sh", "p2-gz"]

    tilfa = topo_json.tilfa_audit(None, mode="link")
    print(
        f"[PARITY OK] 100% agreement across all {checked_pairs}/30 live FRR isisd routes & ECMP next-hop sets! "
        f"(Network TI-LFA coverage: {tilfa['coverage_pct']:.1f}%, 0-SID={tilfa['count_0sid_lfa']}, "
        f"1-SID={tilfa['count_1sid']}, 2-SID={tilfa['count_2sid']})"
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--driver", choices=["auto", "docker", "clab"], default="auto")
    ap.add_argument("--keep", action="store_true", help="Leave containers running after verification")
    ap.add_argument("--save-fixture", type=Path, default=None, help="Save live FRR JSON dump to file")
    args = ap.parse_args()

    driver = args.driver
    if driver == "auto":
        driver = "clab" if shutil.which("containerlab") else "docker"

    deployed_here = False
    try:
        if driver == "docker":
            _docker_deploy()
            deployed_here = True
        elif driver == "clab":
            probe = _run(["docker", "inspect", _container_name("clab", "pe1-bj")], check=False)
            if probe.returncode != 0:
                _run(["containerlab", "deploy", "-t", str(CLAB_FILE), "--reconfigure"])
                deployed_here = True

        _wait_for_isis_convergence(driver)
        verify_parity(driver, save_fixture=args.save_fixture)
    finally:
        if deployed_here and not args.keep:
            if driver == "docker":
                _docker_cleanup()
            elif driver == "clab":
                _run(["containerlab", "destroy", "-t", str(CLAB_FILE), "--cleanup"], check=False)


if __name__ == "__main__":
    sys.exit(main())
