"""Abstract parser contract.

A parser converts raw vendor configuration text into the canonical rule shape:

    {
        "rule_id": str,
        "action": "allow" | "deny",
        "source": str,
        "destination": str,
        "port": str,
        "protocol": "tcp" | "udp" | "ip" | "icmp",
        "raw": str,                 # original line(s) for traceability
    }
"""

from abc import ABC, abstractmethod
from typing import List


class BaseParser(ABC):
    """All vendor parsers must implement this interface."""

    vendor_name: str = "generic"
    confidence_floor: str = "Medium"

    @abstractmethod
    def can_parse(self, text: str) -> bool:
        """Quick sniff test to pick the right parser for a given config blob."""

    @abstractmethod
    def parse(self, text: str) -> List[dict]:
        """Return a list of canonical rule dicts."""
