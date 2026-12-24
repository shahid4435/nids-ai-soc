"""Synthetic host-diversity cases. Expectations use three hosts in 1000 ns."""
from dataclasses import replace

from ..contracts import Endpoint
from .fixtures import evidence, packet


def host(ordinal, address, *, label="A", offset_ns=0, port=443):
    row = packet(ordinal, label=label, offset_ns=offset_ns, port=port)
    return replace(row, destination=Endpoint(address, port))


def scenarios():
    # ID, label, destination suffixes, offsets, expected evidence ordinals.
    for name, description, hosts, times, expected in (
        ("HS-001", "normal services", (1, 2, 1, 2), (0, 1, 2, 3), ()),
        ("HS-002", "diverse", (4, 5, 6), (0, 50, 100), (1, 2, 3)),
        ("HS-003", "below", (1, 2), (0, 1), ()),
        ("HS-004", "exact", (1, 2, 3), (1, 2, 3), (1, 2, 3)),
        ("HS-005", "above", (1, 2, 3, 4), (1, 2, 3, 4), (1, 2, 3)),
        ("HS-006", "inclusive", (1, 2, 3), (0, 500, 1000), (1, 2, 3)),
        ("HS-007", "expired", (1, 2, 3), (0, 500, 1001), ()),
        ("HS-008", "repeated", (1, 1, 1), (1, 2, 3), ()),
        ("HS-009", "benign inventory", (7, 8, 9), (0, 200, 400), (1, 2, 3)),
        ("HS-010", "two sources", (1, 2, 3, 4), (0, 1, 2, 3), ()),
    ):
        rows = [host(i, f"198.51.100.{suffix}", label=name, offset_ns=t)
                for i, (suffix, t) in enumerate(zip(hosts, times, strict=True), 1)]
        if name == "HS-010":
            for i in (2, 3):
                rows[i] = replace(rows[i], source=Endpoint("192.0.2.2", 41000))
        yield name, description, rows, tuple(evidence(name, i) for i in expected)

