"""Count explicit TCP connection starts, never packets or inferred flow starts."""
from collections import deque

from .contracts import Candidate, Endpoint, EvaluationResult, Threshold
from .evidence import canonical_ip, valid_link
from .validation import prepare


def _finding(row, src, active, threshold):
    refs = tuple(dict.fromkeys(ref for start in active for ref in start.evidence_refs))
    return Candidate(
        rule_id="CONNECTION_RATE", rule_version="1", detection_type="connection_rate",
        capture_id=row.capture_id, source=Endpoint(str(src)), protocol=row.protocol,
        window_start_ns=row.timestamp_ns - threshold.window_ns,
        window_end_ns=row.timestamp_ns, observed_value=len(active), threshold=threshold,
        evidence_refs=refs,
        explanation=f"Observed {len(active)} unique TCP connection starts from {src} "
                    f"within {threshold.window_ns} ns.",
        limitations=("Start events do not establish successful connection completion.",
                     "Start frequency alone cannot establish intent or service disruption."),
    )


def evaluate(observations, *, min_connections, window_ns):
    """Return the first crossing per capture and initiating TCP source."""
    try:
        threshold = Threshold("unique_connection_starts", "connections", min_connections, window_ns)
    except ValueError as exc:
        return EvaluationResult("invalid_configuration", limitations=(str(exc),))

    # Observation construction enforces connection_id and initiator_confirmed on starts.
    batch = prepare(observations, observation_type="connection_start", protocols=("TCP",))
    if isinstance(batch, EvaluationResult):
        if batch.status == "unsupported" and any(
                r.protocol == "TCP" and r.observation_type in ("packet", "flow")
                for r in observations):
            return EvaluationResult("insufficient_evidence", excluded_count=len(observations),
                                    limitations=("TCP packets and flows cannot establish unique starts.",))
        return batch

    captures, excluded = batch
    notes = []
    if excluded:
        notes.append("Excluded exact duplicates or observations outside explicit TCP starts.")
    findings = []
    evaluated = repeated = 0
    for capture_id, rows in captures.items():
        seen = {}
        packet_owners = {}
        windows = {}
        crossed = set()
        for row in rows:
            if not all(valid_link(capture_id, ref) for ref in row.evidence_refs):
                return EvaluationResult("invalid_input", limitations=("Invalid capture link.",))
            # Original packet evidence belongs to one connection ID
            # per capture. Opaque context references may be shared.
            for ref in row.evidence_refs:
                if "#packet=" in ref:
                    owner = packet_owners.setdefault(ref, row.connection_id)
                    if owner != row.connection_id:
                        return EvaluationResult(
                            "invalid_input",
                            limitations=("Conflicting packet ownership across connection starts.",),
                        )
            src = canonical_ip(row.source.ip)
            facts = (src, row.source.port, canonical_ip(row.destination.ip),
                     row.destination.port, row.timestamp_ns)
            # Retain identities after expiration and crossing to reject later contradictions.
            if row.connection_id in seen:
                if seen[row.connection_id] != facts:
                    return EvaluationResult("invalid_input", limitations=("Conflicting connection start.",))
                repeated += 1
                continue
            seen[row.connection_id] = facts
            evaluated += 1
            key = (src, row.protocol)
            if key in crossed:
                continue
            if key not in windows:
                windows[key] = deque()
            active = windows[key]
            cutoff = row.timestamp_ns - window_ns
            while active and active[0].timestamp_ns < cutoff:
                active.popleft()
            active.append(row)
            if len(active) >= min_connections:
                findings.append(_finding(row, src, active, threshold))
                crossed.add(key)
                del windows[key]

    if repeated:
        notes.append("Repeated representations of the same connection start counted once.")
    return EvaluationResult("evaluated", tuple(findings), evaluated, excluded + repeated, tuple(notes))
