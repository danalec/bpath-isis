"""bpath-isis: Exact C99 + SIMD Service Provider IS-IS Routing, Flex-Algo, TI-LFA & Resilience Engine."""

from __future__ import annotations

from dataclasses import dataclass

from ._isis_ext import (
    Topology,
    can_leak_prefix,
    detected_kernel,
    format_node_id,
    parse_node_id,
)
from .parsers import (
    from_bgpls_json,
    from_frr_json,
    from_frr_text,
    from_huawei_vrp,
    from_junos_json,
    from_networkx,
    to_networkx,
)

__version__ = "0.1.0"


@dataclass(frozen=True)
class FlexAlgo:
    """RFC 9350 Flexible Algorithm Definition (FAD)."""

    algo_id: int = 128
    metric: str = "delay"
    exclude_any: int = 0
    include_any: int = 0
    include_all: int = 0
    max_ecmp: int = 64

    def to_dict(self) -> dict[str, int | str]:
        return {
            "algo_id": self.algo_id,
            "metric": self.metric,
            "exclude_any": self.exclude_any,
            "include_any": self.include_any,
            "include_all": self.include_all,
            "max_ecmp": self.max_ecmp,
        }


__all__ = [
    "__version__",
    "FlexAlgo",
    "Topology",
    "can_leak_prefix",
    "detected_kernel",
    "format_node_id",
    "from_bgpls_json",
    "from_frr_json",
    "from_frr_text",
    "from_huawei_vrp",
    "from_junos_json",
    "from_networkx",
    "parse_node_id",
    "to_networkx",
]
