"""Batch preparation only. A prepared batch is not a detection result."""
from .contracts import EvaluationResult, Observation


def prepare(observations, *, observation_type, protocols=("TCP", "UDP"), required=()):
    """Return sorted immutable groups, or a terminal result for unusable input."""
    if observation_type not in Observation.supported or not isinstance(protocols, tuple) or not protocols:
        return EvaluationResult("invalid_configuration")
    if not isinstance(required, tuple) or any(
            name not in ("packet_bytes", "tcp_flags", "connection_id",
                         "packet_count", "byte_count", "timestamp_resolution_ns")
            for name in required):
        return EvaluationResult("invalid_configuration")
    if any(not isinstance(p, str) or not p.strip() or p != p.upper() for p in protocols):
        return EvaluationResult("invalid_configuration")
    if not isinstance(observations, (tuple, list)):
        return EvaluationResult("invalid_input")
    unique = {}
    for row in observations:
        if not isinstance(row, Observation):
            return EvaluationResult("invalid_input")
        key = (row.capture_id, row.observation_id)
        if unique.setdefault(key, row) != row:
            return EvaluationResult("invalid_input", limitations=("Conflicting observation ID",))

    groups = {}
    missing = 0
    for row in sorted(unique.values(), key=lambda r: (r.capture_id, r.timestamp_ns, r.observation_id)):
        if row.observation_type != observation_type or row.protocol not in protocols:
            continue
        if any(getattr(row, name) is None for name in required):
            missing += 1
            continue
        groups.setdefault(row.capture_id, []).append(row)
    count = sum(map(len, groups.values()))
    excluded = len(observations) - count
    if not count and observations:
        status = "insufficient_evidence" if missing else "unsupported"
        return EvaluationResult(status, excluded_count=excluded)
    return {key: tuple(rows) for key, rows in groups.items()}, excluded

