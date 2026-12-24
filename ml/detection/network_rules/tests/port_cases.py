"""Extend the two foundation cases with independently authored N03 expectations."""
from dataclasses import replace

from .fixtures import Endpoint, Scenario, evidence, packet, port_cases


def scenarios():
    yield from port_cases()
    # ID, label, ports, offsets in ns, expected representative packet ordinals
    for name, label, ports, offsets, expected in (
        ("PS-003", "below", (80, 443), (0, 1), ()),
        ("PS-004", "exact", (80, 443, 22), (0, 1, 2), (1, 2, 3)),
        ("PS-005", "above", (80, 443, 22, 25), (0, 1, 2, 3), (1, 2, 3)),
        ("PS-006", "inclusive", (80, 443, 22), (0, 500, 1000), (1, 2, 3)),
        ("PS-007", "expired", (80, 443, 22), (0, 500, 1001), ()),
        ("PS-008", "repeat", (80, 80, 80, 80), (1, 2, 3, 4), ()),
        ("PS-009", "benign administration", (22, 443, 8443), (1, 2, 3), (1, 2, 3)),
        ("PS-010", "independent", (22, 443, 8443), (1, 2, 3), ()),
    ):
        rows = [packet(i, label=name, port=p, offset_ns=t)
                for i, (p, t) in enumerate(zip(ports, offsets, strict=True), 1)]
        if name == "PS-010":
            rows[-1] = replace(rows[-1], source=Endpoint("192.0.2.2", 41000))
        yield Scenario(name, label, tuple(rows), int(bool(expected)),
                       tuple(evidence(name, i) for i in expected))

