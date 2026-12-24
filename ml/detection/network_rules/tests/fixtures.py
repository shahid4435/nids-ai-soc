"""Synthetic observations only. Expectations are independent of future rules."""
from dataclasses import dataclass
from hashlib import sha256

from ..contracts import Endpoint, Observation

BASE_NS = 1_700_000_000_123_456_789
SOURCE = Endpoint("192.0.2.1", 41000)
TARGET = Endpoint("198.51.100.2", 443)


def capture(label="A"):
    return "synthetic:capture:sha256:" + sha256(label.encode("utf-8")).hexdigest()


def evidence(label, ordinal):
    if type(ordinal) is not int or ordinal < 1:
        raise ValueError("expected one-based ordinal")
    return f"{capture(label)}#packet={ordinal}"


def packet(ordinal, *, label="A", offset_ns=0, port=443):
    return Observation(capture(label), f"packet:{ordinal:08d}", (evidence(label, ordinal),),
                       "packet", BASE_NS + offset_ns, SOURCE, Endpoint(TARGET.ip, port),
                       "TCP", direction_basis="packet_direction", packet_bytes=64,
                       tcp_flags=2, timestamp_resolution_ns=1)


def flow(label="A"):
    return Observation(capture(label), "flow:1", (evidence(label, 1), evidence(label, 2)),
                       "flow", BASE_NS, SOURCE, TARGET, "TCP", direction_basis="first_observed",
                       flow_start_ns=BASE_NS, flow_end_ns=BASE_NS + 500, packet_count=2,
                       byte_count=128)


def connection_start(ordinal, label="A"):
    return Observation(capture(label), f"start:{ordinal}", (evidence(label, ordinal),),
                       "connection_start", BASE_NS + ordinal, SOURCE, TARGET, "TCP",
                       connection_id=f"synthetic:connection:{label}:{ordinal}",
                       direction_basis="initiator_confirmed")


@dataclass(frozen=True)
class Scenario:
    fixture_id: str
    label: str
    observations: tuple[Observation, ...]
    expected_count: int
    expected_refs: tuple[str, ...]
    distinct_port_threshold: int = 3
    window_ns: int = 1000


def port_cases():
    normal = tuple(packet(i, label="PS-001", offset_ns=i) for i in (1, 2, 3))
    positive = tuple(packet(i, label="PS-002", offset_ns=i, port=p)
                     for i, p in enumerate((443, 80, 8443), 1))
    return (Scenario("PS-001", "benign", normal, 0, ()),
            Scenario("PS-002", "positive", positive, 1,
                     (evidence("PS-002", 1), evidence("PS-002", 2), evidence("PS-002", 3))))


def require_synthetic(rows):
    """Reject unlabelled capture or evidence namespaces in fixture batches."""
    for row in rows:
        if not row.capture_id.startswith("synthetic:capture:sha256:") or not all(
                ref.startswith("synthetic:") for ref in row.evidence_refs):
            raise ValueError("Expected synthetic capture and evidence references")
