"""N04: observed destination packet concentration, independent of initiation."""
from collections import deque
from ipaddress import ip_address
import re

from .contracts import Candidate, Endpoint, EvaluationResult, Threshold
from .validation import prepare


def _packet_ref(row):
    """One observation can identify only one original capture ordinal."""
    refs = set()
    for ref in row.evidence_refs:
        prefix, marker, ordinal = ref.partition("#packet=")
        if marker:
            if prefix != row.capture_id or not re.fullmatch("[1-9][0-9]*", ordinal):
                raise ValueError("Invalid or foreign packet reference")
            refs.add(ref)
    if len(refs) > 1:
        raise ValueError("Ambiguous packet identity")
    return next(iter(refs), None)


def _duplicate(seen, ref, row, key):
    # Optional measurements can be absent on one representation. Remember any
    # supplied values so later contradictions are still caught after crossing.
    facts = (key, row.timestamp_ns, ip_address(row.source.ip), row.source.port,
             row.destination.port)
    flags, size = row.tcp_flags, row.packet_bytes
    previous = seen.get(ref)
    if previous is not None:
        old, old_flags, old_size = previous
        if flags is None:
            flags = old_flags
        if size is None:
            size = old_size
        if (facts != old or (old_flags is not None and old_flags != flags)
                or (old_size is not None and old_size != size)):
            raise ValueError("Contradictory packet evidence")
    seen[ref] = facts, flags, size
    return previous is not None


def _finding(row, dst, active, threshold):
    refs = tuple(dict.fromkeys(ref for item in active for ref in item.evidence_refs))
    return Candidate(
        rule_id="N04", rule_version="1", detection_type="dos_like",
        capture_id=row.capture_id, destination=Endpoint(dst), protocol=row.protocol,
        window_start_ns=row.timestamp_ns - threshold.window_ns,
        window_end_ns=row.timestamp_ns, observed_value=len(active), threshold=threshold,
        evidence_refs=refs,
        explanation=f"Observed {len(active)} {row.protocol} packets directed toward {dst} "
                    f"within {threshold.window_ns} ns.",
        limitations=("Packet volume alone cannot establish service disruption or intent.",
                     "Legitimate transfers and response traffic can also qualify."),
    )


def evaluate(observations, *, min_packets, window_ns):
    """Return the first inclusive packet-count crossing per capture, destination and protocol."""
    try:
        threshold = Threshold("observed_packet_count", "packets", min_packets, window_ns)
    except ValueError as exc:
        return EvaluationResult("invalid_configuration", limitations=(str(exc),))

    batch = prepare(observations, observation_type="packet")
    if isinstance(batch, EvaluationResult) and batch.status != "unsupported":
        return batch
    has_flow = any(r.observation_type == "flow" and r.protocol in ("TCP", "UDP")
                   for r in observations)
    if isinstance(batch, EvaluationResult):
        if has_flow:
            return EvaluationResult("insufficient_evidence", excluded_count=len(observations),
                                    limitations=("Flows lack individual packet timestamps.",))
        return batch

    captures, excluded = batch
    findings = []
    evaluated = missing = 0
    for rows in captures.values():
        seen = {}
        windows = {}
        crossed = set()
        for row in rows:
            dst = str(ip_address(row.destination.ip))
            key = (dst, row.protocol)
            try:
                ref = _packet_ref(row)
                if ref is None:
                    missing += 1
                    excluded += 1
                    continue
                if _duplicate(seen, ref, row, key):
                    excluded += 1
                    continue
            except ValueError as exc:
                return EvaluationResult("invalid_input", limitations=(str(exc),))

            evaluated += 1
            if key in crossed:
                continue
            if key not in windows:
                windows[key] = deque()
            active = windows[key]
            cutoff = row.timestamp_ns - window_ns
            while active and active[0].timestamp_ns < cutoff:
                active.popleft()
            active.append(row)
            if len(active) >= min_packets:
                findings.append(_finding(row, dst, active, threshold))
                crossed.add(key)
                del windows[key]

    notes = []
    if missing:
        notes.append("Excluded observations without packet references.")
    if has_flow:
        notes.append("Excluded flows without individual packet timing.")
    if excluded and not notes:
        notes.append("Excluded duplicate or unsupported observations.")
    status = "insufficient_evidence" if missing and not evaluated else "evaluated"
    return EvaluationResult(status, tuple(findings), evaluated, excluded, tuple(notes))

