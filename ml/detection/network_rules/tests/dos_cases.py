"""Independent N04 expectations. All cases use three packets in 1000 ns."""
from dataclasses import replace

from ..contracts import Endpoint
from .fixtures import evidence, flow, packet


def scenarios():
    # Case, description, packet offsets, expected supporting ordinals.
    for name, description, offsets, expected in (
        ("DS-001", "ordinary", (0, 5000, 10000), ()),
        ("DS-002", "concentration", (0, 5, 9), (1, 2, 3)),
        ("DS-003", "below", (10, 20), ()),
        ("DS-004", "exact", (1, 2, 3), (1, 2, 3)),
        ("DS-005", "above", (1, 2, 3, 4, 5), (1, 2, 3)),
        ("DS-006", "inclusive", (0, 500, 1000), (1, 2, 3)),
        ("DS-007", "expired", (0, 500, 1001), ()),
        ("DS-008", "benign backup", (0, 250, 500, 750), (1, 2, 3)),
        ("DS-009", "two destinations", (0, 1, 2, 3), ()),
    ):
        rows = [packet(i, label=name, offset_ns=t) for i, t in enumerate(offsets, 1)]
        if name == "DS-008":
            rows = [replace(r, tcp_flags=0x18, packet_bytes=1400) for r in rows]
        if name == "DS-009":
            for i in (1, 3):
                rows[i] = replace(rows[i], destination=Endpoint("198.51.100.3", 443))
        yield name, description, rows, "evaluated", tuple(evidence(name, i) for i in expected)
    yield "DS-010", "flow only", [flow("DS-010")], "insufficient_evidence", ()

