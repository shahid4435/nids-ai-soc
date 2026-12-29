"""Opt-in experimental rule execution over one retained NET-01 snapshot.

The caller holds the workspace lock and supplies an authorized run and its N02
bundle. No caller-supplied observations, persistence or operational decisions.
"""
from dataclasses import dataclass, field
from types import MappingProxyType, ModuleType
from typing import Mapping

from ml.detection.network_rules import (connection_rate, dos_like, host_sweep, login_port_burst, port_scan,
                                        stealth_scan, syn_flood)
from ml.detection.network_rules.contracts import Candidate, EvaluationResult, Threshold
from . import network_observations, offline
from .schema import digest


@dataclass(frozen=True)
class _Rule:
    module: ModuleType
    detection_type: str
    minimum: str
    metric: str
    unit: str
    group: str = "pair"  # Which addresses identify a finding: "pair", "source" or "destination".
    distinct: str | None = None  # What must differ inside the window: "port", "host" or each packet.


# Each configuration version is a closed set. No dynamic imports or implicit threshold defaults.
_RULES = {
    "N03": _Rule(port_scan, "port_scan", "min_ports", "distinct_destination_ports", "ports", distinct="port"),
    "N04": _Rule(dos_like, "dos_like", "min_packets", "observed_packet_count", "packets", group="destination"),
    "HOST_SWEEP": _Rule(host_sweep, "host_sweep", "min_hosts", "distinct_destination_hosts", "hosts",
                        group="source", distinct="host"),
    "CONNECTION_RATE": _Rule(connection_rate, "connection_rate", "min_connections",
                             "unique_connection_starts", "connections", group="source"),
    "SYN_FLOOD": _Rule(syn_flood, "syn_flood", "min_requests", "connection_request_count", "packets",
                       group="destination"),
    "STEALTH_SCAN": _Rule(stealth_scan, "stealth_scan", "min_ports", "distinct_probed_ports", "ports",
                          distinct="port"),
    "LOGIN_PORT_BURST": _Rule(login_port_burst, "login_port_burst", "min_requests",
                              "login_port_request_count", "packets"),
}
# Version 1 stays exactly as published: the same rules, identifiers and stored bytes.
# Version 2 adds the three TCP rules built on packet_window.
_VERSIONS = {
    "network-detection-config-v1": ("N03", "N04", "HOST_SWEEP", "CONNECTION_RATE"),
    "network-detection-config-v2": tuple(_RULES),
}


@dataclass(frozen=True)
class DetectionConfig:
    """Each rule of the configuration's version is explicitly enabled with a Threshold or disabled (None)."""
    config_id: str
    rules: Mapping[str, Threshold | None]
    schema_version: str = "network-detection-config-v1"
    experimental: bool = field(default=True, init=False)
    rule_version: str = field(default="1", init=False)


@dataclass(frozen=True)
class RuleOutcome:
    """Counts account for every original record, including NET-01 exclusions."""
    status: str
    evaluated_count: int
    excluded_count: int
    candidates: tuple[Candidate, ...] = ()
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class DetectionRun:
    config: DetectionConfig
    batch: network_observations.ObservationBatch
    outcomes: Mapping[str, RuleOutcome]


def _fields(value, expected, label):
    if (type(value) is not dict or len(value) != len(expected)
            or any(type(key) is not str or key not in expected for key in value)):
        raise ValueError(f"Expected {label} fields {', '.join(expected)}")
    return value.copy()


def _positive(value, maximum, label):
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"{label} requires an integer from 1 to {maximum}")
    return value


def parse_config(config):
    """Validate a JSON-compatible dict and hash the exact validated settings."""
    snapshot = _fields(config, ("schema_version", "experimental", "rules"), "configuration")
    version = snapshot["schema_version"]
    if type(version) is not str or version not in _VERSIONS:
        raise ValueError("Unsupported detection configuration version")
    names = _VERSIONS[version]
    if snapshot["experimental"] is not True:
        raise ValueError("Only explicitly experimental settings are supported")
    rules = snapshot["rules"] = _fields(snapshot["rules"], names, "rules")
    thresholds = {}
    for name in names:
        spec, raw = _RULES[name], rules[name]
        if type(raw) is not dict or type(raw.get("enabled")) is not bool:
            raise ValueError(f"{name} requires explicit boolean enablement")
        fields = ("rule_version", "enabled")
        if raw["enabled"]:
            fields += (spec.minimum, "window_ns")
        rule = rules[name] = _fields(raw, fields, name)
        if type(rule["rule_version"]) is not str or rule["rule_version"] != DetectionConfig.rule_version:
            raise ValueError(f"Unsupported {name} version")
        thresholds[name] = None
        if rule["enabled"]:
            limit = min(65536, offline.MAX_PACKETS) if spec.distinct == "port" else offline.MAX_PACKETS
            value = _positive(rule[spec.minimum], limit, spec.minimum)
            window = _positive(rule["window_ns"], (1 << 63) - 1, "window_ns")
            thresholds[name] = Threshold(spec.metric, spec.unit, value, window)
    return DetectionConfig(digest(snapshot), MappingProxyType(thresholds), version)


def _consistent(result, name, threshold, batch, packets):
    """Check v1 output accounting and identity without replaying rule logic."""
    if not isinstance(result, EvaluationResult):
        return False
    if result.evaluated_count + result.excluded_count != len(packets):
        return False
    if result.status in ("insufficient_evidence", "unsupported"):
        return name != "N04" and result.evaluated_count == 0 and not result.candidates
    if result.status != "evaluated" or not result.evaluated_count or name == "CONNECTION_RATE":
        return False  # NET-01 supplies packets only.
    if name == "N04" and result.excluded_count:
        return False  # Every NET-01 packet is eligible for this rule.

    spec = _RULES[name]
    used, groups = set(), set()
    for candidate in result.candidates:
        src, dst = candidate.source, candidate.destination
        group = (src, dst, candidate.protocol)
        if (candidate.rule_id != name or candidate.rule_version != DetectionConfig.rule_version
                or candidate.detection_type != spec.detection_type
                or candidate.capture_id != batch.capture_id or candidate.threshold != threshold
                or candidate.status != "NEEDS_REVIEW" or candidate.severity is not None
                or candidate.schema_version != "network-candidate-v1" or not candidate.limitations
                or candidate.observed_value != threshold.value
                or candidate.observed_value != len(candidate.evidence_refs)
                or group in groups or (src is None) != (spec.group == "destination")
                or (dst is None) != (spec.group == "source")):
            return False
        groups.add(group)
        represented = set()
        previous = (candidate.window_start_ns, "")
        for ref in candidate.evidence_refs:
            row = packets.get(ref)
            if (row is None or ref in used or row.protocol != candidate.protocol
                    or (src and (src.ip != row.source.ip or src.port is not None))
                    or (dst and (dst.ip != row.destination.ip or dst.port is not None))
                    or (row.timestamp_ns, row.observation_id) <= previous):
                return False
            previous = (row.timestamp_ns, row.observation_id)
            if spec.distinct == "port":
                represented.add(row.destination.port)
            elif spec.distinct == "host":
                represented.add(row.destination.ip)  # NET-01 already canonicalized the address.
            used.add(ref)
        if previous[0] != candidate.window_end_ns:
            return False
        if spec.distinct and len(represented) != candidate.observed_value:
            return False
    return len(used) <= result.evaluated_count


def _evaluate(name, threshold, batch, packets, total):
    if threshold is None:
        return RuleOutcome("disabled", 0, total)
    if not packets:
        unsupported = total and set(batch.exclusions) <= {"unsupported", "fragmented"}
        return RuleOutcome("unsupported" if unsupported else "insufficient_evidence", 0, total,
                           limitations=("No supported packet observations.",))

    spec = _RULES[name]
    try:
        result = spec.module.evaluate(batch.observations, window_ns=threshold.window_ns,
                                      **{spec.minimum: threshold.value})
        if not _consistent(result, name, threshold, batch, packets):
            return RuleOutcome("failed", 0, total, limitations=("Invalid rule result.",))
    except Exception:
        # Isolate failures per rule. Never expose raw exception or packet text.
        return RuleOutcome("failed", 0, total, limitations=("Rule execution failed.",))

    excluded = total - result.evaluated_count
    status = "partial" if result.status == "evaluated" and excluded else result.status
    notes = result.limitations
    if batch.exclusions:
        notes += ("Some records were excluded before evaluation. See batch.exclusions.",)
    if name == "CONNECTION_RATE":
        notes += ("Packet observations do not establish confirmed TCP connection starts.",)
    return RuleOutcome(status, result.evaluated_count, excluded, result.candidates, notes)


def execute(workspace, run_id, *, bundle, config):
    """Reject invalid settings or evidence before dispatch. Report failures per rule."""
    settings = parse_config(config)
    batch = network_observations.load_observations(workspace, run_id, bundle=bundle)
    batch.verify(batch.observations, workspace=workspace, run_id=run_id)
    total = len(batch.observations) + sum(batch.exclusions.values())
    capture = bundle["capture"]
    if (batch.run_id != run_id or batch.capture_id != capture["capture_id"]
            or total != capture["packet_statistics"].get("packets_read", 0)):
        raise ValueError("Inconsistent retained observation batch")
    packets = {row.evidence_refs[0]: row for row in batch.observations}
    outcomes = {name: _evaluate(name, threshold, batch, packets, total)
                for name, threshold in settings.rules.items()}
    return DetectionRun(settings, batch, MappingProxyType(outcomes))
