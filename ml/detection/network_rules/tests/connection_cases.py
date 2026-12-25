"""Independent expectations using three explicit starts in 1000 ns."""
from dataclasses import replace

from ..contracts import Endpoint
from .fixtures import BASE_NS, connection_start, evidence, flow, packet


def starts(times, label="A"):
    return [replace(connection_start(i, label), timestamp_ns=BASE_NS + t,
                    source=Endpoint("192.0.2.1", 41000 + i))
            for i, t in enumerate(times, 1)]


def scenarios():
    # ID, description, original event offsets and expected supporting ordinals.
    for name, description, times, expected in (
        ("CR-001", "normal", (0, 2000, 4000), ()),
        ("CR-002", "elevated", (0, 100, 200), (1, 2, 3)),
        ("CR-003", "below", (1, 2), ()),
        ("CR-004", "exact", (1, 2, 3), (1, 2, 3)),
        ("CR-005", "above", (1, 2, 3, 4), (1, 2, 3)),
        ("CR-006", "inclusive", (0, 500, 1000), (1, 2, 3)),
        ("CR-007", "expired", (0, 500, 1001), ()),
        ("CR-008", "existing connection packets", (0,), ()),
        ("CR-009", "benign service reconnects", (0, 400, 800), (1, 2, 3)),
        ("CR-010", "first observed flow", (), ()),
        ("CR-011", "repeat representations", (0, 100), ()),
    ):
        rows = starts(times, name)
        if name == "CR-008":
            rows.extend(replace(packet(i, label=name, offset_ns=i), source=rows[0].source,
                                connection_id=rows[0].connection_id, tcp_flags=16)
                        for i in (2, 3, 4))
        if name == "CR-010":
            yield name, description, [flow(name)], "insufficient_evidence", ()
            continue
        if name == "CR-011":
            rows.append(replace(rows[0], observation_id="second-view"))
        yield name, description, rows, "evaluated", tuple(evidence(name, i) for i in expected)
