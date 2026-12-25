"""Provisional, in-memory network contracts. All times are epoch nanoseconds."""
from dataclasses import dataclass, field
from ipaddress import ip_address
from typing import ClassVar


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _text(value):
    _require(isinstance(value, str) and value.strip(), "expected nonempty string")


def _integer(value, minimum=None):
    _require(type(value) is int and (minimum is None or value >= minimum),
             f"expected integer with minimum {minimum}")


def _strings(values, required=False):
    _require(isinstance(values, tuple) and (not required or values), "invalid string tuple")
    for value in values:
        _text(value)


@dataclass(frozen=True)
class Endpoint:
    ip: str
    port: int | None = None

    def __post_init__(self):
        _text(self.ip)
        ip_address(self.ip)
        if self.port is not None:
            _integer(self.port, 0)
            _require(self.port <= 65535, "port out of range")


@dataclass(frozen=True)
class Observation:
    capture_id: str
    observation_id: str
    evidence_refs: tuple[str, ...]
    observation_type: str
    timestamp_ns: int
    source: Endpoint
    destination: Endpoint
    protocol: str
    packet_bytes: int | None = None
    tcp_flags: int | None = None
    connection_id: str | None = None
    direction_basis: str = "unknown"
    flow_start_ns: int | None = None
    flow_end_ns: int | None = None
    packet_count: int | None = None
    byte_count: int | None = None
    timestamp_resolution_ns: int | None = None
    schema_version: str = "network-observation-v1"
    supported: ClassVar = ("packet", "flow", "connection_start")

    def __post_init__(self):
        _require(self.schema_version == "network-observation-v1", "wrong observation schema")
        for value in (self.capture_id, self.observation_id, self.observation_type, self.protocol):
            _text(value)
        _strings(self.evidence_refs, required=True)
        _integer(self.timestamp_ns)
        _require(self.protocol == self.protocol.upper(), "use uppercase protocol")
        for endpoint in (self.source, self.destination):
            _require(isinstance(endpoint, Endpoint), "missing endpoint")
            if self.protocol in ("TCP", "UDP"):
                _require(endpoint.port is not None, "missing transport port")
        if self.timestamp_resolution_ns is not None:
            _integer(self.timestamp_resolution_ns, 1)
        _require(self.direction_basis in ("unknown", "packet_direction", "first_observed",
                                          "initiator_confirmed"), "invalid direction")
        if self.connection_id is not None:
            _text(self.connection_id)
        if self.observation_type == "connection_start":
            _text(self.connection_id)
            _require(self.direction_basis == "initiator_confirmed", "unconfirmed start")
        if self.packet_bytes is not None or self.tcp_flags is not None:
            _require(self.observation_type == "packet", "packet fields on non-packet")
        if self.packet_bytes is not None:
            _integer(self.packet_bytes, 1)
        if self.tcp_flags is not None:
            _integer(self.tcp_flags, 0)
            _require(self.protocol == "TCP" and self.tcp_flags <= 511, "invalid TCP flags")
        if self.observation_type == "flow":
            _integer(self.flow_start_ns)
            _integer(self.flow_end_ns)
            _require(self.timestamp_ns == self.flow_start_ns <= self.flow_end_ns,
                     "invalid flow interval")
            if self.packet_count is not None:
                _integer(self.packet_count, 1)
            if self.byte_count is not None:
                _integer(self.byte_count, 0)
        else:
            _require(all(v is None for v in (self.flow_start_ns, self.flow_end_ns,
                                             self.packet_count, self.byte_count)),
                     "flow fields on non-flow")


@dataclass(frozen=True)
class Threshold:
    metric: str
    unit: str
    value: int
    window_ns: int

    def __post_init__(self):
        _text(self.metric)
        _text(self.unit)
        _integer(self.value, 1)
        _integer(self.window_ns, 1)


@dataclass(frozen=True)
class Candidate:
    rule_id: str
    rule_version: str
    detection_type: str
    capture_id: str
    window_start_ns: int
    window_end_ns: int
    observed_value: int
    threshold: Threshold
    evidence_refs: tuple[str, ...]
    explanation: str
    source: Endpoint | None = None
    destination: Endpoint | None = None
    protocol: str | None = None
    limitations: tuple[str, ...] = ()
    schema_version: str = field(default="network-candidate-v1", init=False)
    status: str = field(default="NEEDS_REVIEW", init=False)
    severity: None = field(default=None, init=False)

    def __post_init__(self):
        for value in (self.rule_id, self.rule_version, self.detection_type,
                      self.capture_id, self.explanation):
            _text(value)
        _integer(self.window_start_ns)
        _integer(self.window_end_ns)
        _integer(self.observed_value, 0)
        _require(isinstance(self.threshold, Threshold), "missing threshold")
        _require(self.window_end_ns - self.window_start_ns == self.threshold.window_ns,
                 "window mismatch")
        _require(self.observed_value >= self.threshold.value, "below threshold")
        _strings(self.evidence_refs, required=True)
        _require(len(set(self.evidence_refs)) == len(self.evidence_refs), "duplicate evidence")
        _strings(self.limitations)
        for endpoint in (self.source, self.destination):
            _require(endpoint is None or isinstance(endpoint, Endpoint), "invalid endpoint")
        if self.protocol is not None:
            _text(self.protocol)


@dataclass(frozen=True)
class EvaluationResult:
    status: str
    candidates: tuple[Candidate, ...] = ()
    evaluated_count: int = 0
    excluded_count: int = 0
    limitations: tuple[str, ...] = ()

    def __post_init__(self):
        _require(self.status in ("evaluated", "insufficient_evidence", "unsupported",
                                 "invalid_input", "invalid_configuration"), "invalid status")
        _integer(self.evaluated_count, 0)
        _integer(self.excluded_count, 0)
        _strings(self.limitations)
        _require(isinstance(self.candidates, tuple) and
                 all(isinstance(c, Candidate) for c in self.candidates), "invalid candidates")
        if self.candidates:
            _require(self.status == "evaluated" and self.evaluated_count > 0,
                     "candidates require evaluation")

